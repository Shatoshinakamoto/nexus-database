// =============================================================================
// File: crates/nxdb/src/table/calc.rs
// Purpose: calculates a table book (row OMS-D1) and explains a calculated cell (row OMS-D6).
//          Every constant, column formula and formula cell is a node; an edge says "reads". The nodes are put in order
//          by their strongly connected components (Tarjan), so each is calculated once, after what it reads. Columns
//          that read each other only through `prev(...)` (running totals, also across several columns) are calculated
//          together row by row; any other loop is a true cycle and is refused with its path, `A.X -> A.Y -> A.X`.
// Inputs:  a parsed `Book` (UNTRUSTED text, already within the caps of sheet.rs).
// Outputs: `Calc`: the value of every cell; `Trace`: which cells a value was made from.
// Security controls: no recursion over the graph, so a long chain cannot exhaust the stack (CWE-674); at most
//          2,000,000 edges (CWE-400); an aggregate over a column is calculated once, not once per row (CWE-407);
//          formulas are data, never run (CWE-94).
// Dependencies: std only.
// =============================================================================

use std::ops::{Div, Mul, Neg};
use super::formula::{Expr, Op};
use super::num::{Dim, Exact, Num, Unit};
use super::sheet::{Book, Rule, Ty, Value};
use serde::Serialize;
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

/// Most "reads" links between formulas.
const MAX_EDGES: usize = 2_000_000;
/// Most rows a trace lists for one column.
const MAX_TRACE_ROWS: usize = 20;
/// Deepest trace.
pub const MAX_TRACE_DEPTH: usize = 8;
/// Most entries in one trace.
const MAX_TRACE: usize = 200;

/// Aggregates of a whole column.
const AGGREGATES: &str = "sum, mean, estimate, min, max, count, trues, stdev or stderr";

/// Something with a formula.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Node {
    Const(usize),
    /// Sheet, column.
    Rule(usize, usize),
    /// Sheet, column, row.
    Cell(usize, usize, usize),
}

/// How a formula reads another node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reads {
    /// The same row (or a constant or a single cell).
    Same,
    /// The row above.
    Prev,
    /// The whole column.
    Whole,
}

/// The calculated values of a book.
#[derive(Debug, Clone, Default)]
pub struct Calc {
    consts: Vec<Value>,
    /// Values of the columns that have a formula.
    pub rules: HashMap<(usize, usize), Vec<Value>>,
    cells: HashMap<(usize, usize, usize), Value>,
}

/// A calculation problem: where (`Sheet.Col[row]`, `Sheet.Col` or a constant's name) and what.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Fault {
    pub at: String,
    pub error: String,
}

fn error(msg: impl AsRef<str>) -> Value {
    Value::Error(msg.as_ref().into())
}

impl Calc {
    /// The value of a constant.
    pub(super) fn constant(&self, i: usize) -> Value {
        self.consts[i].clone()
    }

    /// Puts stored values back (file.rs).
    pub(super) fn set_singles(&mut self, consts: Vec<Value>, cells: HashMap<(usize, usize, usize), Value>) {
        (self.consts, self.cells) = (consts, cells);
    }

    /// The value of one cell. A cell that does not fit its column reads as an error.
    pub fn get(&self, b: &Book, si: usize, ci: usize, ri: usize) -> Value {
        let c = &b.sheets[si].cols[ci];
        if c.rule.is_some() {
            return match self.rules.get(&(si, ci)).and_then(|v| v.get(ri)) {
                Some(v) => v.clone(),
                None => error("not calculated"),
            };
        }
        if c.cells.contains_key(&ri) {
            return match self.cells.get(&(si, ci, ri)) {
                Some(v) => v.clone(),
                None => error("not calculated"),
            };
        }
        c.literal(ri).unwrap_or_else(error)
    }

    /// Every cell that could not be calculated, each cause once (cells that only read a failed cell are left out).
    pub fn faults(&self, b: &Book) -> Vec<Fault> {
        let mut out: Vec<Fault> = Vec::new();
        let mut seen: Vec<*const u8> = Vec::new();
        // A copied error shares its text, so the pointer tells the cause from the cells that read it.
        let mut push = |at: String, v: &Value| {
            if let Value::Error(e) = v {
                if out.len() < 100 && !seen.contains(&e.as_ptr()) {
                    seen.push(e.as_ptr());
                    let error = e.to_string();
                    out.push(Fault { at, error });
                }
            }
        };
        for (i, v) in self.consts.iter().enumerate() {
            push(b.consts[i].0.clone(), v);
        }
        let mut cols: Vec<_> = self.rules.iter().collect();
        cols.sort_by_key(|(k, _)| **k);
        for ((s, c), vals) in cols {
            for (r, v) in vals.iter().enumerate() {
                push(node_name(b, Node::Cell(*s, *c, r)), v);
            }
        }
        let mut cells: Vec<_> = self.cells.iter().collect();
        cells.sort_by_key(|(k, _)| **k);
        for ((s, c, r), v) in cells {
            push(node_name(b, Node::Cell(*s, *c, *r)), v);
        }
        out
    }

    /// How many calculated numbers had to be rounded because their exact fraction became too large.
    pub fn rounded(&self) -> usize {
        let rows = self.rules.values().flatten();
        let all = rows.chain(self.cells.values()).chain(&self.consts);
        all.filter(|v| matches!(v, Value::Num(n) if !n.v.is_exact())).count()
    }
}

fn node_name(b: &Book, n: Node) -> String {
    let col = |s: usize, c: usize| format!("{}.{}", b.sheets[s].name, b.sheets[s].cols[c].name);
    match n {
        Node::Const(i) => b.consts[i].0.clone(),
        Node::Rule(s, c) => col(s, c),
        Node::Cell(s, c, r) => format!("{}[{r}]", col(s, c)),
    }
}

/// What a formula names.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Target {
    Const(usize),
    Col(usize, usize),
}

/// Looks a plain name up: a column of the formula's own sheet first, then a constant.
fn find(b: &Book, sheet: Option<usize>, name: &str) -> Result<Target, String> {
    if let Some(si) = sheet {
        if let Some(ci) = b.sheets[si].col(name) {
            return Ok(Target::Col(si, ci));
        }
    }
    match b.consts.iter().position(|c| c.0 == name) {
        Some(i) => Ok(Target::Const(i)),
        None => Err(format!("unknown name `{name}`")),
    }
}

/// The whole column an expression stands for (`Col` or `Sheet.Col`), if it does.
fn whole(b: &Book, sheet: Option<usize>, x: &Expr) -> Result<Option<(usize, usize)>, String> {
    match x {
        Expr::Name(n) => match find(b, sheet, n) {
            Ok(Target::Col(s, c)) => Ok(Some((s, c))),
            _ => Ok(None),
        },
        Expr::Field(s, c) => {
            let si = b.sheet(s).ok_or_else(|| format!("no sheet `{s}`"))?;
            let ci = b.sheets[si]
                .col(c)
                .ok_or_else(|| format!("sheet `{s}` has no column `{c}`"))?;
            Ok(Some((si, ci)))
        }
        _ => Ok(None),
    }
}

/// A column a formula reads, how, and the row when it is written as a number.
struct Use {
    target: Target,
    reads: Reads,
    row: Option<i128>,
}

/// Every direct use in a formula. Unknown names are left out: the calculation reports them.
fn uses(b: &Book, sheet: Option<usize>, x: &Expr, out: &mut Vec<Use>) {
    let mut add = |target, reads, row| out.push(Use { target, reads, row });
    match x {
        Expr::Num(_) | Expr::Text(_) | Expr::Bool(_) => {}
        Expr::Name(n) => {
            if let Ok(t) = find(b, sheet, n) {
                add(t, Reads::Same, None);
            }
        }
        Expr::Field(..) => {
            if let Ok(Some((s, c))) = whole(b, sheet, x) {
                add(Target::Col(s, c), Reads::Whole, None);
            }
        }
        Expr::Index(on, i) => {
            if let Ok(Some((s, c))) = whole(b, sheet, on) {
                let row = match &**i {
                    Expr::Num(n) => n.v.whole(),
                    Expr::Neg(n) => match &**n {
                        Expr::Num(n) => n.v.whole().map(|n| -n),
                        _ => None,
                    },
                    _ => None,
                };
                add(Target::Col(s, c), Reads::Whole, row);
            }
            uses(b, sheet, i, out);
        }
        Expr::Call { name, args, method } => {
            let mut rest = &args[..];
            if let (Some(first), true) = (args.first(), *method || name == "prev") {
                if let Ok(Some((s, c))) = whole(b, sheet, first) {
                    let how = if name == "prev" { Reads::Prev } else { Reads::Whole };
                    add(Target::Col(s, c), how, None);
                    rest = &args[1..];
                }
            }
            for a in rest {
                uses(b, sheet, a, out);
            }
        }
        Expr::Neg(a) | Expr::Not(a) => uses(b, sheet, a, out),
        Expr::Bin(_, l, r) => {
            uses(b, sheet, l, out);
            uses(b, sheet, r, out);
        }
    }
}

fn row_at(row: i128, rows: usize) -> Option<usize> {
    let r = if row < 0 { row.checked_add(rows as i128)? } else { row };
    usize::try_from(r).ok().filter(|r| *r < rows)
}

/// The nodes of a book and what each reads.
struct Graph {
    nodes: Vec<Node>,
    edges: Vec<Vec<(usize, Reads)>>,
}

fn rule_of(b: &Book, n: Node) -> &Rule {
    match n {
        Node::Const(i) => &b.consts[i].1,
        Node::Rule(s, c) => b.sheets[s].cols[c].rule.as_ref().expect("a Rule node has a formula"),
        Node::Cell(s, c, r) => &b.sheets[s].cols[c].cells[&r],
    }
}

fn graph(b: &Book) -> Result<Graph, String> {
    let mut nodes: Vec<Node> = (0..b.consts.len()).map(Node::Const).collect();
    for (s, sh) in b.sheets.iter().enumerate() {
        for (c, col) in sh.cols.iter().enumerate() {
            if col.rule.is_some() {
                nodes.push(Node::Rule(s, c));
            }
            nodes.extend(col.cells.keys().map(|r| Node::Cell(s, c, *r)));
        }
    }
    let id: HashMap<Node, usize> = nodes.iter().enumerate().map(|(i, n)| (*n, i)).collect();
    let mut total = 0;
    let mut edges = Vec::with_capacity(nodes.len());
    for n in &nodes {
        let (sheet, row) = match *n {
            Node::Const(_) => (None, None),
            Node::Rule(s, _) => (Some(s), None),
            Node::Cell(s, _, r) => (Some(s), Some(r)),
        };
        let mut found = Vec::new();
        uses(b, sheet, &rule_of(b, *n).expr, &mut found);
        let mut es: Vec<(usize, Reads)> = Vec::new();
        for u in found {
            match u.target {
                Target::Const(i) => es.push((id[&Node::Const(i)], Reads::Same)),
                Target::Col(s, c) => {
                    let col = &b.sheets[s].cols[c];
                    if col.rule.is_some() {
                        // `prev` and "same row" only mean that for a formula that runs down the same rows.
                        let down = matches!(n, Node::Rule(..)) && sheet == Some(s);
                        es.push((id[&Node::Rule(s, c)], if down { u.reads } else { Reads::Whole }));
                    } else if !col.cells.is_empty() {
                        // A single cell reads one row when that row is known, else any of the column's formula cells.
                        let one = match (u.reads, row, u.row) {
                            (Reads::Same, Some(r), _) => Some(Some(r)),
                            (Reads::Prev, Some(r), _) => Some(r.checked_sub(1)),
                            (Reads::Whole, _, Some(r)) => Some(row_at(r, b.sheets[s].rows)),
                            _ => None,
                        };
                        match one {
                            Some(r) => {
                                es.extend(r.and_then(|r| id.get(&Node::Cell(s, c, r))).map(|i| (*i, Reads::Whole)))
                            }
                            None => es.extend(col.cells.keys().map(|r| (id[&Node::Cell(s, c, *r)], Reads::Whole))),
                        }
                    }
                }
            }
        }
        total += es.len();
        // SECURITY: many formulas that each read many formula cells would otherwise grow without limit (CWE-400).
        if total > MAX_EDGES {
            return Err(format!("the formulas read each other more than {MAX_EDGES} times"));
        }
        edges.push(es);
    }
    Ok(Graph { nodes, edges })
}

/// Strongly connected components, each after the ones it reads (Tarjan, with its own stack).
fn components(edges: &[Vec<(usize, Reads)>]) -> Vec<Vec<usize>> {
    let n = edges.len();
    let (mut index, mut low) = (vec![usize::MAX; n], vec![0; n]);
    let mut on = vec![false; n];
    let (mut stack, mut out, mut next) = (Vec::new(), Vec::new(), 0);
    for root in 0..n {
        if index[root] != usize::MAX {
            continue;
        }
        let mut work = vec![(root, 0usize)];
        while let Some((v, e)) = work.pop() {
            if e == 0 {
                (index[v], low[v]) = (next, next);
                next += 1;
                stack.push(v);
                on[v] = true;
            }
            if let Some(&(w, _)) = edges[v].get(e) {
                work.push((v, e + 1));
                if index[w] == usize::MAX {
                    work.push((w, 0));
                } else if on[w] {
                    low[v] = low[v].min(index[w]);
                }
                continue;
            }
            if let Some(&(up, _)) = work.last() {
                low[up] = low[up].min(low[v]);
            }
            if low[v] == index[v] {
                let mut comp = Vec::new();
                while let Some(w) = stack.pop() {
                    on[w] = false;
                    comp.push(w);
                    if w == v {
                        break;
                    }
                }
                comp.reverse();
                out.push(comp);
            }
        }
    }
    out
}

/// Orders the columns of one component so that each comes after the ones it reads on the same row. A loop without
/// `prev`, or one that needs a whole column, is returned as the nodes on it.
fn row_order(comp: &[usize], edges: &[Vec<(usize, Reads)>]) -> Result<Vec<usize>, Vec<usize>> {
    let inside: HashMap<usize, usize> = comp.iter().enumerate().map(|(i, v)| (*v, i)).collect();
    let next = |v: usize| {
        let it = edges[v]
            .iter()
            .filter(|(w, r)| *r != Reads::Prev && inside.contains_key(w));
        it.map(|(w, _)| *w)
    };
    // Reading a whole column of the component can never be done row by row: show the way back.
    for &v in comp {
        if let Some((w, _)) = edges[v]
            .iter()
            .find(|(w, r)| *r == Reads::Whole && inside.contains_key(w))
        {
            let mut from: HashMap<usize, usize> = HashMap::from([(*w, *w)]);
            let mut queue = std::collections::VecDeque::from([*w]);
            while let Some(x) = queue.pop_front() {
                if x == v {
                    break;
                }
                for (y, _) in edges[x].iter().filter(|(y, _)| inside.contains_key(y)) {
                    from.entry(*y).or_insert_with(|| {
                        queue.push_back(*y);
                        x
                    });
                }
            }
            let mut back = vec![v];
            let mut x = v;
            while x != *w {
                x = from[&x];
                back.push(x);
            }
            back.push(v);
            back.reverse();
            return Err(back);
        }
    }
    let mut state = vec![0u8; comp.len()];
    let mut out = Vec::with_capacity(comp.len());
    for &root in comp {
        let mut path = vec![(root, next(root).collect::<Vec<_>>())];
        if state[inside[&root]] != 0 {
            continue;
        }
        state[inside[&root]] = 1;
        while let Some((v, todo)) = path.last_mut() {
            let v = *v;
            match todo.pop() {
                None => {
                    state[inside[&v]] = 2;
                    out.push(v);
                    path.pop();
                }
                Some(w) if state[inside[&w]] == 0 => {
                    state[inside[&w]] = 1;
                    path.push((w, next(w).collect()));
                }
                Some(w) if state[inside[&w]] == 1 => {
                    let from = path.iter().position(|(x, _)| *x == w).unwrap_or(0);
                    let mut cycle: Vec<usize> = path[from..].iter().map(|(x, _)| *x).collect();
                    cycle.push(w);
                    return Err(cycle);
                }
                Some(_) => {}
            }
        }
    }
    Ok(out)
}

/// Calculates every formula of the book.
///
/// Problems of single cells (a division by zero, two units that do not fit) become error values
/// ([`Calc::faults`] lists them).
///
/// # Errors
/// A true cycle, with its path; or more links between formulas than the cap.
pub fn calculate(b: &Book) -> Result<Calc, String> {
    let g = graph(b)?;
    let mut calc = Calc {
        consts: vec![Value::Empty; b.consts.len()],
        ..Calc::default()
    };
    let memo = RefCell::new(HashMap::new());
    for comp in components(&g.edges) {
        let looped = comp.len() > 1 || g.edges[comp[0]].iter().any(|(w, _)| *w == comp[0]);
        let order = if looped {
            row_order(&comp, &g.edges).map_err(|path| {
                let names: Vec<String> = path.iter().map(|i| node_name(b, g.nodes[*i])).collect();
                let hint = "a column may read itself only on the row above, with `prev(Column, start)`";
                format!("circular reference: {}; {hint}", names.join(" -> "))
            })?
        } else {
            comp
        };
        // Only column formulas can be in a loop that passed `row_order`: every other edge is a `Whole` one.
        if let [one] = order[..] {
            match g.nodes[one] {
                Node::Const(i) => {
                    let v = Eval {
                        b,
                        calc: &calc,
                        memo: &memo,
                        sheet: None,
                        row: 0,
                    }
                    .run(&b.consts[i].1.expr);
                    calc.consts[i] = v;
                    continue;
                }
                Node::Cell(s, c, r) => {
                    let e = Eval {
                        b,
                        calc: &calc,
                        memo: &memo,
                        sheet: Some(s),
                        row: r,
                    };
                    let v = conform(b, s, c, e.run(&b.sheets[s].cols[c].cells[&r].expr));
                    calc.cells.insert((s, c, r), v);
                    continue;
                }
                Node::Rule(..) => {}
            }
        }
        let cols: Vec<(usize, usize)> = order
            .iter()
            .filter_map(|i| match g.nodes[*i] {
                Node::Rule(s, c) => Some((s, c)),
                _ => None,
            })
            .collect();
        let Some(&(si, _)) = cols.first() else { continue };
        for key in &cols {
            calc.rules.insert(*key, Vec::with_capacity(b.sheets[si].rows));
        }
        for row in 0..b.sheets[si].rows {
            for &(s, c) in &cols {
                let e = Eval {
                    b,
                    calc: &calc,
                    memo: &memo,
                    sheet: Some(s),
                    row,
                };
                let v = conform(b, s, c, e.run(&rule_of(b, Node::Rule(s, c)).expr));
                if let Some(col) = calc.rules.get_mut(&(s, c)) {
                    col.push(v);
                }
            }
        }
    }
    Ok(calc)
}

/// Evaluates one more formula against a calculated book (`Runs.Rate.mean()`), outside any row.
///
/// # Errors
/// A formula that cannot be read; the value itself may be `Value::Error`.
pub fn eval(b: &Book, calc: &Calc, formula: &str) -> Result<Value, String> {
    let x = super::formula::parse(formula).map_err(|e| format!("{} (at character {})", e.msg, e.at + 1))?;
    let memo = RefCell::new(HashMap::new());
    Ok(Eval {
        b,
        calc,
        memo: &memo,
        sheet: None,
        row: 0,
    }
    .run(&x))
}

/// Checks a calculated value against the column's type and shows it in the column's unit.
fn conform(b: &Book, s: usize, c: usize, v: Value) -> Value {
    let col = &b.sheets[s].cols[c];
    let ok = match (&v, col.ty) {
        (Value::Empty | Value::Error(_), _) | (_, None) => true,
        (Value::Num(_), Some(t)) => t == Ty::Number,
        (Value::Text(_), Some(t)) => t == Ty::Text,
        (Value::Bool(_), Some(t)) => t == Ty::Bool,
    };
    match (v, &col.unit) {
        (v, _) if !ok => error(format!(
            "the column is {} but this is {}",
            col.ty.map_or("", Ty::name),
            v.kind()
        )),
        (Value::Num(n), Some(u)) => n.shown_in(u).map_or_else(error, Value::Num),
        (v, _) => v,
    }
}

type Memo = RefCell<HashMap<(usize, usize, String), Value>>;

/// One evaluation: the book, what is calculated so far, and the current row.
struct Eval<'a> {
    b: &'a Book,
    calc: &'a Calc,
    memo: &'a Memo,
    sheet: Option<usize>,
    row: usize,
}

/// Unwraps a value of one kind, or returns the error (an error read from another cell is passed on as it is).
macro_rules! want {
    ($v:expr, $kind:ident, $what:expr) => {
        match $v {
            Value::$kind(x) => x,
            Value::Error(e) => return Value::Error(e),
            other => {
                return error(
                    format!("{} needs {}, not {}", $what, stringify!($kind), other.kind())
                        .replace("needs Num,", "needs a number,")
                        .replace("needs Bool,", "needs true or false,")
                        .replace("needs Text,", "needs text,"),
                )
            }
        }
    };
}

impl Eval<'_> {
    /// The value of a formula. Recursion is bounded by the parser's nesting cap.
    fn run(&self, x: &Expr) -> Value {
        match x {
            Expr::Num(n) => Value::Num(n.clone()),
            Expr::Text(t) => Value::Text(t.as_str().into()),
            Expr::Bool(b) => Value::Bool(*b),
            Expr::Name(n) => match find(self.b, self.sheet, n) {
                Ok(Target::Const(i)) => self.calc.consts[i].clone(),
                Ok(Target::Col(s, c)) => self.calc.get(self.b, s, c, self.row),
                Err(e) => error(e),
            },
            Expr::Field(s, c) => error(format!(
                "`{s}.{c}` is a whole column: use `.sum()` or another aggregate, or a row such as `[0]`"
            )),
            Expr::Index(on, i) => {
                let (s, c) = match whole(self.b, self.sheet, on) {
                    Ok(Some(k)) => k,
                    Ok(None) => return error("only a column can be indexed"),
                    Err(e) => return error(e),
                };
                let n = want!(self.run(i), Num, "a row number");
                let Some(k) = n.v.whole().filter(|_| n.dim == Dim::NONE) else {
                    return error("a row number must be whole");
                };
                let rows = self.b.sheets[s].rows;
                match row_at(k, rows) {
                    Some(r) => self.calc.get(self.b, s, c, r),
                    None => error(format!("row {k} is out of range ({rows} rows)")),
                }
            }
            Expr::Call { name, args, method } => self.call(name, args, *method),
            Expr::Neg(a) => {
                let n = want!(self.run(a), Num, "`-`");
                Value::Num(Num { v: n.v.neg(), ..n })
            }
            Expr::Not(a) => Value::Bool(!want!(self.run(a), Bool, "`not`")),
            Expr::Bin(op @ (Op::And | Op::Or), l, r) => {
                let a = want!(self.run(l), Bool, "`and`/`or`");
                if a == (*op == Op::Or) {
                    return Value::Bool(a);
                }
                Value::Bool(want!(self.run(r), Bool, "`and`/`or`"))
            }
            Expr::Bin(op, l, r) => binary(*op, self.run(l), self.run(r)),
        }
    }

    fn call(&self, name: &str, args: &[Expr], method: bool) -> Value {
        if let (true, Some(on)) = (method, args.first()) {
            match whole(self.b, self.sheet, on) {
                Ok(Some((s, c))) if args.len() == 1 => return self.aggregate(name, s, c),
                Ok(Some(_)) => return error(format!("`{name}` of a column takes no arguments")),
                Ok(None) => {}
                Err(e) => return error(e),
            }
        }
        let count = |n: std::ops::RangeInclusive<usize>| match n.contains(&args.len()) {
            true => Ok(()),
            false => Err(error(format!("`{name}` does not take {} argument(s)", args.len()))),
        };
        let arg = |i: usize| self.run(&args[i]);
        macro_rules! args {
            ($n:expr) => {
                if let Err(e) = count($n) {
                    return e;
                }
            };
        }
        match name {
            "prev" => {
                args!(1..=2);
                let (Expr::Name(n), Some(si)) = (&args[0], self.sheet) else {
                    return error("`prev` needs a column of the same sheet");
                };
                let Some(ci) = self.b.sheets[si].col(n) else {
                    return error(format!("unknown column `{n}`"));
                };
                match self.row.checked_sub(1) {
                    Some(r) => self.calc.get(self.b, si, ci, r),
                    None if args.len() == 2 => arg(1),
                    None => Value::Empty,
                }
            }
            "if" => {
                args!(3..=3);
                let yes = want!(arg(0), Bool, "`if`");
                arg(if yes { 1 } else { 2 })
            }
            "to" => {
                args!(2..=2);
                let n = want!(arg(0), Num, "`to`");
                let u = want!(arg(1), Text, "`to`");
                let r = Unit::parse(&u).and_then(|u| n.shown_in(&Arc::new(u)));
                r.map_or_else(error, Value::Num)
            }
            "abs" => {
                args!(1..=1);
                let n = want!(arg(0), Num, "`abs`");
                Value::Num(Num { v: n.v.abs(), ..n })
            }
            "round" => {
                args!(1..=2);
                let n = want!(arg(0), Num, "`round`");
                let places = match args.len() {
                    1 => Some(0),
                    _ => {
                        let p = want!(arg(1), Num, "`round`");
                        p.v.whole().filter(|w| (0..=18).contains(w) && p.dim == Dim::NONE)
                    }
                };
                let Some(places) = places else {
                    return error("places must be 0..18");
                };
                // In the shown unit, so `round(1234ms, 0)` rounds milliseconds.
                let f = n.unit.as_ref().map_or(Exact::ONE, |u| u.factor);
                let v = n.v.div(f).round(places as u32).mul(f);
                Value::Num(Num { v, ..n })
            }
            "min" | "max" => {
                args!(2..=16);
                let vals: Vec<Value> = args.iter().map(|a| self.run(a)).collect();
                aggregate(name, || vals.iter().cloned())
            }
            _ => error(format!("unknown function `{name}`")),
        }
    }

    /// `Column.sum()` and the like, calculated once per column.
    fn aggregate(&self, m: &str, s: usize, c: usize) -> Value {
        let key = (s, c, m.to_string());
        if let Some(v) = self.memo.borrow().get(&key) {
            return v.clone();
        }
        let v = aggregate(m, || (0..self.b.sheets[s].rows).map(|r| self.calc.get(self.b, s, c, r)));
        self.memo.borrow_mut().insert(key, v.clone());
        v
    }
}

fn binary(op: Op, a: Value, b: Value) -> Value {
    let same = match (&a, &b) {
        (Value::Error(_), _) => return a,
        (_, Value::Error(_)) => return b,
        (Value::Text(x), Value::Text(y)) => Some(x == y),
        (Value::Bool(x), Value::Bool(y)) => Some(x == y),
        _ => None,
    };
    match (op, same) {
        (Op::Eq, Some(s)) => return Value::Bool(s),
        (Op::Ne, Some(s)) => return Value::Bool(!s),
        _ => {}
    }
    let (Value::Num(x), Value::Num(y)) = (&a, &b) else {
        return error(format!("cannot calculate with {} and {}", a.kind(), b.kind()));
    };
    let r = match op {
        Op::Add => x.add(y, false),
        Op::Sub => x.add(y, true),
        Op::Mul => x.mul(y, false),
        Op::Div => x.mul(y, true),
        Op::Pow => x.pow(y),
        Op::Pm if x.unc.is_some() || y.unc.is_some() => Err("`±` takes two exact values".into()),
        Op::Pm if y.dim != x.dim && y.dim != Dim::NONE => Err(format!(
            "the uncertainty measures {} but the value {}",
            y.dim.name(),
            x.dim.name()
        )),
        Op::Pm => {
            // A plain uncertainty is in the value's own unit: `20ms ± 3`.
            let f = match (&x.unit, y.dim == Dim::NONE && y.unit.is_none()) {
                (Some(u), true) => u.factor.f(),
                _ => 1.0,
            };
            Ok(Num {
                unc: Some((y.v.f() * f).abs()),
                ..x.clone()
            })
        }
        _ => {
            return match x.order(y) {
                Err(e) => error(e),
                Ok(o) => Value::Bool(match op {
                    Op::Eq => o.is_eq(),
                    Op::Ne => o.is_ne(),
                    Op::Lt => o.is_lt(),
                    Op::Le => o.is_le(),
                    Op::Gt => o.is_gt(),
                    _ => o.is_ge(),
                }),
            }
        }
    };
    r.map_or_else(error, Value::Num)
}

/// An aggregate over values; empty cells do not count. `vals` is called again for the second pass of the spread.
fn aggregate<I: Iterator<Item = Value>>(m: &str, vals: impl Fn() -> I) -> Value {
    if !AGGREGATES.replace(" or", ",").split(", ").any(|a| a == m) {
        return error(format!("unknown aggregate `{m}`; use {AGGREGATES}"));
    }
    let count = |n: usize| Value::Num(Num::plain(Exact::int(n as i128)));
    let (mut n, mut trues) = (0usize, 0usize);
    let mut sum: Option<Num> = None;
    let mut best: Option<Num> = None;
    // Uncertainties add in quadrature.
    let mut unc: Option<f64> = None;
    for v in vals() {
        match v {
            Value::Empty => continue,
            Value::Error(_) => return v,
            Value::Bool(b) => trues += usize::from(b),
            _ => {}
        }
        n += 1;
        if m == "count" || m == "trues" {
            continue;
        }
        let Value::Num(x) = v else {
            return error(format!("`{m}` needs numbers, but the column holds {}", v.kind()));
        };
        if m == "min" || m == "max" {
            let Some(b) = &best else {
                best = Some(x);
                continue;
            };
            match x.order(b) {
                Err(e) => return error(e),
                Ok(o) if (m == "min" && o.is_lt()) || (m == "max" && o.is_gt()) => best = Some(x),
                Ok(_) => {}
            }
            continue;
        }
        if let Some(u) = x.unc {
            unc = Some(unc.unwrap_or(0.0) + u * u);
        }
        let x = Num { unc: None, ..x };
        sum = match sum {
            None => Some(x),
            Some(s) => match s.add(&x, false) {
                Ok(s) => Some(s),
                Err(e) => return error(e),
            },
        };
    }
    match m {
        "count" => return count(n),
        "trues" => return count(trues),
        "min" | "max" if best.is_some() => return Value::Num(best.unwrap_or_else(|| Num::plain(Exact::ZERO))),
        _ => {}
    }
    let Some(sum) = sum else {
        return error(format!("`{m}` of an empty column"));
    };
    let sum = Num {
        unc: unc.map(f64::sqrt),
        ..sum
    };
    if m == "sum" {
        return Value::Num(sum);
    }
    let mean = Num {
        v: sum.v.div(Exact::int(n as i128)),
        unc: sum.unc.map(|u| u / n as f64),
        ..sum
    };
    if m == "mean" {
        return Value::Num(mean);
    }
    if n < 2 {
        return error(format!("`{m}` needs at least two values"));
    }
    let mid = mean.v.f();
    let square = |v: Value| match v {
        Value::Num(x) => (x.v.f() - mid).powi(2),
        _ => 0.0,
    };
    let stdev = (vals().map(square).sum::<f64>() / (n as f64 - 1.0)).sqrt();
    let stderr = stdev / (n as f64).sqrt();
    Value::Num(match m {
        "estimate" => Num {
            unc: Some(stderr),
            ..mean
        },
        _ => Num {
            v: Exact::Approx(if m == "stdev" { stdev } else { stderr }),
            unc: None,
            ..mean
        },
    })
}

/// Text of a value for tables and reports: `21.3 ± 1.8 tok/s`, `true`, an empty text, or `#ERROR`.
pub fn show(v: &Value) -> String {
    match v {
        Value::Empty => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Num(n) => n.text(),
        Value::Text(t) => t.to_string(),
        Value::Error(_) => "#ERROR".into(),
    }
}

/// One value of a trace and what it was made from.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Trace {
    /// `Sheet.Col[row]`, `Sheet.Col[a..b]` for a whole column, or a constant's name. Rows count from 0.
    pub cell: String,
    /// The value with its unit and uncertainty; for a whole column its first values.
    pub value: String,
    /// The exact fraction of a calculated number.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exact: Option<String>,
    /// The formula, for a calculated value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formula: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub from: Vec<Trace>,
}

/// Which cells the value at `at` was made from (`Runs.Rate[3]`, `Summary.Value[0]` or a constant), `depth` steps
/// back.
///
/// # Errors
/// An unknown sheet, column, row or constant.
pub fn trace(b: &Book, calc: &Calc, at: &str, depth: usize) -> Result<Trace, String> {
    let node = if let Some(i) = b.consts.iter().position(|c| c.0 == at) {
        Node::Const(i)
    } else {
        let say = || "name a cell as `Sheet.Column[row]` (rows count from 0) or a constant".to_string();
        let (col, row) = at.strip_suffix(']').and_then(|a| a.split_once('[')).ok_or_else(say)?;
        let (s, c) = col.split_once('.').ok_or_else(say)?;
        let si = b
            .sheet(s)
            .ok_or_else(|| format!("no sheet `{}`", super::sheet::short(s)))?;
        let ci = b.sheets[si].col(c);
        let ci = ci.ok_or_else(|| format!("sheet `{s}` has no column `{}`", super::sheet::short(c)))?;
        let rows = b.sheets[si].rows;
        let ri = row.parse().ok().and_then(|r| row_at(r, rows));
        Node::Cell(
            si,
            ci,
            ri.ok_or_else(|| format!("sheet `{s}` has rows 0 to {}", rows.saturating_sub(1)))?,
        )
    };
    let mut left = MAX_TRACE;
    Ok(step(b, calc, node, depth.min(MAX_TRACE_DEPTH), &mut left))
}

fn step(b: &Book, calc: &Calc, node: Node, depth: usize, left: &mut usize) -> Trace {
    let (v, rule, sheet, row) = match node {
        Node::Const(i) => (calc.consts[i].clone(), Some(&b.consts[i].1), None, 0),
        Node::Rule(s, c) => return column_step(b, calc, s, c),
        Node::Cell(s, c, r) => {
            let col = &b.sheets[s].cols[c];
            (
                calc.get(b, s, c, r),
                col.rule.as_ref().or_else(|| col.cells.get(&r)),
                Some(s),
                r,
            )
        }
    };
    let mut t = Trace {
        cell: node_name(b, node),
        value: show(&v),
        exact: match (&v, rule) {
            (Value::Num(n), Some(_)) => Some(n.fraction()),
            _ => None,
        },
        formula: rule.map(|r| r.text.clone()),
        error: match &v {
            Value::Error(e) => Some(e.to_string()),
            _ => None,
        },
        from: vec![],
    };
    let Some(rule) = rule.filter(|_| depth > 0) else {
        return t;
    };
    let mut found = Vec::new();
    uses(b, sheet, &rule.expr, &mut found);
    let mut seen: BTreeMap<Node, ()> = BTreeMap::new();
    for u in found {
        let n = match (u.target, u.reads) {
            (Target::Const(i), _) => Some(Node::Const(i)),
            (Target::Col(s, c), Reads::Same) => Some(Node::Cell(s, c, row)),
            (Target::Col(s, c), Reads::Prev) => row.checked_sub(1).map(|r| Node::Cell(s, c, r)),
            (Target::Col(s, c), Reads::Whole) => match u.row {
                Some(r) => row_at(r, b.sheets[s].rows).map(|r| Node::Cell(s, c, r)),
                None => Some(Node::Rule(s, c)),
            },
        };
        let Some(n) = n else { continue };
        // SECURITY: a formula with many inputs cannot make the answer grow without limit (CWE-400).
        if seen.insert(n, ()).is_none() && *left > 0 {
            *left -= 1;
            t.from.push(step(b, calc, n, depth - 1, left));
        }
    }
    t
}

/// A whole column in a trace: its rows and first values.
fn column_step(b: &Book, calc: &Calc, s: usize, c: usize) -> Trace {
    let rows = b.sheets[s].rows;
    let mut vals: Vec<String> = (0..rows.min(MAX_TRACE_ROWS))
        .map(|r| show(&calc.get(b, s, c, r)))
        .collect();
    if rows > MAX_TRACE_ROWS {
        vals.push(format!("... {} more", rows - MAX_TRACE_ROWS));
    }
    Trace {
        cell: format!("{}[0..{rows}]", node_name(b, Node::Rule(s, c))),
        value: vals.join(", "),
        exact: None,
        formula: b.sheets[s].cols[c].rule.as_ref().map(|r| r.text.clone()),
        error: None,
        from: vec![],
    }
}

/// One sheet as a Markdown table of calculated values (the layout of `nexus-sheet print`).
pub fn print_sheet(b: &Book, calc: &Calc, si: usize, rows: std::ops::Range<usize>) -> String {
    let s = &b.sheets[si];
    let mut grid: Vec<Vec<String>> = vec![s.cols.iter().map(|c| c.name.clone()).collect()];
    for r in rows.start..rows.end.min(s.rows) {
        let cell = |c: usize| {
            let t = show(&calc.get(b, si, c, r));
            // SECURITY: a value cannot add cells or rows (CWE-116).
            t.replace('\\', "\\\\").replace('|', "\\|").replace(['\n', '\r'], " ")
        };
        grid.push((0..s.cols.len()).map(cell).collect());
    }
    let width = |c: usize| grid.iter().map(|r| r[c].chars().count()).max().unwrap_or(3).max(3);
    let widths: Vec<usize> = (0..s.cols.len()).map(width).collect();
    let mut out = String::new();
    for (i, r) in grid.iter().enumerate() {
        let cells: Vec<String> = r.iter().zip(&widths).map(|(c, w)| format!("{c:<w$}")).collect();
        out.push_str(&format!("| {} |\n", cells.join(" | ")));
        if i == 0 {
            let dashes: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
            out.push_str(&format!("| {} |\n", dashes.join(" | ")));
        }
    }
    out
}

/// Every sheet of the book, calculated.
pub fn print(b: &Book, calc: &Calc) -> String {
    let one = |si: usize| {
        let s = &b.sheets[si];
        format!("sheet {}\n\n{}\n", s.name, print_sheet(b, calc, si, 0..s.rows))
    };
    (0..b.sheets.len()).map(one).collect()
}

#[cfg(test)]
mod tests {
    use super::super::sheet::tests::BENCH;
    use super::*;

    fn calc(src: &str) -> (Book, Calc) {
        let b = Book::parse(src).unwrap_or_else(|d| panic!("{d:?}"));
        let c = calculate(&b).unwrap_or_else(|e| panic!("{e}"));
        (b, c)
    }

    /// Same answers as the reference program: `nexus-sheet print` wrote bench.expected.
    #[test]
    fn the_worked_example_matches_nexus_sheet() {
        let (b, c) = calc(BENCH);
        assert!(c.faults(&b).is_empty());
        assert_eq!(print(&b, &c), include_str!("../../tests/data/table/bench.expected"));
        assert_eq!(c.rounded(), 0);
    }

    const TWO: &str = "sheet A\n| N | X | Y | Z |\n| --- | --- | --- | --- |\n| 1 | * | * | * |\n| 2 | * | * | * |\n| 3 | * | * | * |\n";

    #[test]
    fn running_columns_may_read_each_other_on_the_row_above() {
        // X and Y feed each other, one through the row above: 1-row steps, in an order found by itself.
        let (b, c) = calc(&format!("{TWO}Z := X.sum() + Y\nY := X * 2\nX := prev(Y, 0) + N\n"));
        let col = |ci: usize| (0..3).map(|r| show(&c.get(&b, 0, ci, r))).collect::<Vec<_>>().join(" ");
        assert_eq!(
            (col(1).as_str(), col(2).as_str(), col(3).as_str()),
            ("1 4 11", "2 8 22", "18 24 38")
        );
        assert!(c.faults(&b).is_empty());
    }

    #[test]
    fn true_cycles_are_refused_with_their_path() {
        let e = |f: &str| calculate(&Book::parse(&format!("{TWO}{f}")).unwrap()).unwrap_err();
        assert!(
            e("X := Y\nY := Z\nZ := X\n").contains("A.X -> A.Y -> A.Z -> A.X"),
            "{}",
            e("X := Y\nY := Z\nZ := X\n")
        );
        assert!(e("X := X + 1\nY := 1\nZ := 1\n").contains("A.X -> A.X"));
        // The running total of a share of itself needs the whole column: not a row-by-row loop.
        let m = e("X := prev(Y, 0)\nY := N / X.sum()\nZ := 1\n");
        assert!(
            m.contains("A.Y -> A.X -> A.Y") || m.contains("A.X -> A.Y -> A.X"),
            "{m}"
        );
        let e = calculate(&Book::parse("const A = B\nconst B = A\n").unwrap()).unwrap_err();
        assert!(e.contains("A -> B -> A"), "{e}");
        let cells = "sheet S\n| V |\n| --- |\n| = V[1] |\n| = V[0] |\n";
        let e = calculate(&Book::parse(cells).unwrap()).unwrap_err();
        assert!(e.contains("S.V[0] -> S.V[1] -> S.V[0]"), "{e}");
        // Cells of one column may read each other when there is no loop.
        let (b, c) = calc("sheet S\n| V |\n| --- |\n| = V[1] * 2 |\n| = V[2] + 1 |\n| 5 |\n");
        assert_eq!(show(&c.get(&b, 0, 0, 0)), "12");
    }

    #[test]
    fn a_long_chain_does_not_need_a_deep_stack() {
        let n = 9_000;
        let mut s = "sheet S\n| V |\n| --- |\n| 1 |\n".to_string();
        (0..n).for_each(|i| s.push_str(&format!("| = V[{i}] + 1 |\n")));
        let (b, c) = calc(&s);
        assert_eq!(show(&c.get(&b, 0, 0, n)), (n + 1).to_string());
    }

    #[test]
    fn a_failed_cell_is_reported_once_and_passed_on() {
        let (b, c) = calc(&format!("{TWO}X := 6 / (N - 2)\nY := X + 1\nZ := X.sum()\n"));
        assert_eq!(show(&c.get(&b, 0, 1, 0)), "-6");
        let f = c.faults(&b);
        assert_eq!(f.len(), 1, "{f:?}");
        assert_eq!((f[0].at.as_str(), f[0].error.as_str()), ("A.X[1]", "division by zero"));
        assert!(matches!(c.get(&b, 0, 3, 0), Value::Error(_)));
        // Wrong type or unit for the column.
        let (b, c) = calc("sheet A\nX : Number ms\nY : Text\n| X | Y |\n| --- | --- |\n| * | * |\nX := 1GB\nY := 2\n");
        assert_eq!(c.faults(&b).len(), 2);
    }

    #[test]
    fn a_result_too_large_to_be_exact_is_marked() {
        let rows: String = (0..200).map(|i| format!("| {} | * |\n", 1_000_003 + 2 * i)).collect();
        let (b, c) = calc(&format!(
            "sheet A\n| N | X |\n| --- | --- |\n{rows}X := 1 / N\nsheet S\n| V |\n| --- |\n| = A.X.sum() |\n"
        ));
        assert_eq!(c.rounded(), 1);
        let t = trace(&b, &c, "S.V[0]", 1).unwrap();
        assert!(t.exact.unwrap().starts_with('~'));
        let want: f64 = (0..200).map(|i| 1.0 / (1_000_003 + 2 * i) as f64).sum();
        let Value::Num(n) = c.get(&b, 1, 0, 0) else { panic!() };
        assert!((n.v.f() - want).abs() < 1e-15);
    }

    #[test]
    fn a_trace_names_the_cells_a_value_was_made_from() {
        let (b, c) = calc(BENCH);
        let t = trace(&b, &c, "Runs.Total[2]", 8).unwrap();
        assert_eq!(
            (t.value.as_str(), t.formula.as_deref()),
            ("41.8 s", Some("prev(Total, 0s) + Seconds"))
        );
        let from: Vec<&str> = t.from.iter().map(|x| x.cell.as_str()).collect();
        assert_eq!(from, ["Runs.Total[1]", "Runs.Seconds[2]"]);
        assert_eq!(t.from[0].from[0].cell, "Runs.Total[0]");
        let t = trace(&b, &c, "Summary.Value[0]", 1).unwrap();
        assert_eq!(
            (t.value.as_str(), t.from[0].cell.as_str()),
            ("21.3 ± 1.8 tok/s", "Runs.Rate[0..5]")
        );
        assert_eq!(
            trace(&b, &c, "Runs.Rate[0]", 1).unwrap().exact.unwrap(),
            "2560/139 tok/s"
        );
        for bad in [
            "Runs.Rate",
            "Runs.Rate[9]",
            "No.Rate[0]",
            "Runs.No[0]",
            "x",
            "Runs.Rate[]",
        ] {
            assert!(trace(&b, &c, bad, 1).is_err(), "{bad}");
        }
    }

    #[test]
    fn every_function_and_operator() {
        let (b, c) = calc(BENCH);
        let e = |f: &str| show(&eval(&b, &c, f).unwrap());
        for (f, want) in [
            ("0.1 + 0.2 == 0.3", "true"),
            ("round(1234.5ms, 0)", "1235 ms"),
            ("abs(-2s) + 1s", "3 s"),
            ("if(Target > 10tok/s, 'fast', 'slow')", "fast"),
            ("not (1 < 2 and 2 >= 3)", "true"),
            ("max(1s, 200ms, 0.5min)", "0.5 min"),
            ("20ms ± 3", "20 ± 3 ms"),
            ("(20ms +/- 3ms).to('s')", "0.02 ± 0.003 s"),
            ("2 ^ -2", "0.25"),
            ("Runs.Seconds[-1]", "10.1 s"),
            ("Runs.Machine.count()", "5"),
            ("'a' != 'b'", "true"),
        ] {
            assert_eq!(e(f), want, "{f}");
        }
        for f in [
            "Runs.Rate",
            "Runs.Machine.sum()",
            "nope",
            "f(1)",
            "1 + 'a'",
            "round(1, 99)",
            "Runs.Rate[99]",
            "prev(1)",
            "Runs.Rate.median()",
            "1GB + 1s",
        ] {
            assert_eq!(e(f), "#ERROR", "{f}");
        }
    }
}
