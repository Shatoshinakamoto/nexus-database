// =============================================================================
// File: crates/nxdb/src/table/formula.rs
// Purpose: reads one table formula (rows OMS-D1, OMS-D6) into a small tree: numbers with units, names, whole columns
//          (`Sheet.Col`), rows (`Col[-1]`), aggregates (`Col.sum()`) and functions. The grammar is the `.nxs` one
//          (nexus-engine docs/files/nxs-sheet-format.md).
// Inputs:  formula text from sheets and view files (UNTRUSTED).
// Outputs: `Expr`, or an error with the byte position in the formula.
// Security controls: formulas become data and are never run as code (CWE-94, CWE-95); length 4,096 bytes, nesting 64,
//          16 arguments (CWE-400, CWE-674).
// Dependencies: std only.
// =============================================================================

use super::num::{number_prefix, Num};

/// Longest formula in bytes.
pub const MAX_LEN: usize = 4096;
/// Deepest nesting.
const MAX_DEPTH: usize = 64;
/// Most arguments of a function.
const MAX_ARGS: usize = 16;

/// Two-sided operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Or,
    And,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Add,
    Sub,
    Mul,
    Div,
    Pow,
    /// `value ± uncertainty`
    Pm,
}

/// A formula.
#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Num(Num),
    Text(String),
    Bool(bool),
    /// A column of this sheet on the current row, or a constant.
    Name(String),
    /// `Sheet.Col`: a whole column.
    Field(String, String),
    /// `Col[i]`
    Index(Box<Expr>, Box<Expr>),
    /// `f(args)`; `x.f(args)` is `Call(f, [x, args])` with `method` set.
    Call {
        name: String,
        args: Vec<Expr>,
        method: bool,
    },
    Neg(Box<Expr>),
    Not(Box<Expr>),
    Bin(Op, Box<Expr>, Box<Expr>),
}

/// What is wrong with a formula, and where (byte offset).
#[derive(Debug, Clone, PartialEq)]
pub struct FormulaError {
    pub at: usize,
    pub msg: String,
}

fn err<T>(at: usize, msg: impl Into<String>) -> Result<T, FormulaError> {
    Err(FormulaError { at, msg: msg.into() })
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Num(Num),
    Text(String),
    Word(String),
    Sym(&'static str),
    End,
}

/// Longer symbols first, so `<=` is not read as `<`.
const SYMS: [&str; 19] = [
    "==", "!=", "<=", ">=", "+/-", "±", "+", "-", "*", "/", "^", "<", ">", "(", ")", ",", ".", "[", "]",
];

fn lex(src: &str) -> Result<Vec<(Tok, usize)>, FormulaError> {
    if src.len() > MAX_LEN {
        return err(0, format!("a formula may have at most {MAX_LEN} bytes"));
    }
    let mut out = Vec::new();
    let mut i = 0;
    while let Some(c) = src[i..].chars().next() {
        let rest = &src[i..];
        let (tok, used) = if c.is_whitespace() {
            i += c.len_utf8();
            continue;
        } else if c.is_ascii_digit() {
            match number_prefix(rest, false) {
                Ok(Some((n, used))) => (Tok::Num(n), used),
                Ok(None) => return err(i, "bad number"),
                Err(e) => return err(i, e),
            }
        } else if c.is_alphabetic() || c == '_' {
            let end = rest
                .find(|x: char| !(x.is_alphanumeric() || x == '_'))
                .unwrap_or(rest.len());
            (Tok::Word(rest[..end].to_string()), end)
        } else if c == '\'' || c == '"' {
            match rest[1..].find(c) {
                Some(n) => (Tok::Text(rest[1..1 + n].to_string()), n + 2),
                None => return err(i, "text is not closed"),
            }
        } else if let Some(s) = SYMS.iter().find(|s| rest.starts_with(**s)) {
            (Tok::Sym(if *s == "+/-" { "±" } else { s }), s.len())
        } else if c == '=' {
            return err(i, "write `==` to compare");
        } else {
            return err(i, format!("unexpected `{}`", c.escape_default()));
        };
        out.push((tok, i));
        i += used;
    }
    out.push((Tok::End, src.len()));
    Ok(out)
}

struct Parser {
    toks: Vec<(Tok, usize)>,
    pos: usize,
    depth: usize,
}

/// Parses one formula.
///
/// # Errors
/// The first problem, with its position.
pub fn parse(src: &str) -> Result<Expr, FormulaError> {
    let mut p = Parser {
        toks: lex(src)?,
        pos: 0,
        depth: 0,
    };
    let e = p.or()?;
    match p.peek() {
        Tok::End => Ok(e),
        _ => err(p.at(), "expected the end of the formula"),
    }
}

/// The left-to-right operators of one precedence level.
type Level = &'static [(&'static str, Op)];
const COMPARE: Level = &[
    ("==", Op::Eq),
    ("!=", Op::Ne),
    ("<=", Op::Le),
    (">=", Op::Ge),
    ("<", Op::Lt),
    (">", Op::Gt),
];
const SUM: Level = &[("+", Op::Add), ("-", Op::Sub)];
const PRODUCT: Level = &[("*", Op::Mul), ("/", Op::Div)];

fn bin(op: Op, a: Expr, b: Expr) -> Expr {
    Expr::Bin(op, Box::new(a), Box::new(b))
}

impl Parser {
    fn peek(&self) -> &Tok {
        &self.toks[self.pos].0
    }
    fn at(&self) -> usize {
        self.toks[self.pos].1
    }
    /// Takes the next token when it is the symbol or word `s`.
    fn take(&mut self, s: &str) -> bool {
        let hit = match self.peek() {
            Tok::Sym(x) => *x == s,
            Tok::Word(w) => w == s,
            _ => false,
        };
        self.pos += usize::from(hit);
        hit
    }
    fn expect(&mut self, s: &str) -> Result<(), FormulaError> {
        if self.take(s) {
            Ok(())
        } else {
            err(self.at(), format!("expected `{s}`"))
        }
    }
    /// Runs `f` one level deeper. SECURITY: the cap keeps every later walk of the tree off the stack limit (CWE-674).
    fn nested(&mut self, f: impl Fn(&mut Self) -> Result<Expr, FormulaError>) -> Result<Expr, FormulaError> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return err(self.at(), format!("nested deeper than {MAX_DEPTH}"));
        }
        let e = f(self);
        self.depth -= 1;
        e
    }
    fn or(&mut self) -> Result<Expr, FormulaError> {
        let mut e = self.and()?;
        while self.take("or") {
            e = bin(Op::Or, e, self.and()?);
        }
        Ok(e)
    }
    fn and(&mut self) -> Result<Expr, FormulaError> {
        let mut e = self.not()?;
        while self.take("and") {
            e = bin(Op::And, e, self.not()?);
        }
        Ok(e)
    }
    fn not(&mut self) -> Result<Expr, FormulaError> {
        if self.take("not") {
            return Ok(Expr::Not(Box::new(self.nested(Self::not)?)));
        }
        self.level(COMPARE, |p| p.level(SUM, |p| p.level(PRODUCT, Self::neg)))
    }
    fn level(
        &mut self,
        ops: Level,
        next: impl Fn(&mut Self) -> Result<Expr, FormulaError>,
    ) -> Result<Expr, FormulaError> {
        let mut e = next(self)?;
        let mut n = 0;
        while let Some((_, op)) = ops.iter().find(|(s, _)| self.take(s)) {
            // A chain `a + b + c ...` makes the tree deeper on the left, so it counts too (CWE-674).
            n += 1;
            if n > 4 * MAX_DEPTH {
                return err(self.at(), "too many operators in a row; use a helper column");
            }
            e = bin(*op, e, next(self)?);
        }
        Ok(e)
    }
    fn neg(&mut self) -> Result<Expr, FormulaError> {
        if self.take("-") {
            return Ok(Expr::Neg(Box::new(self.nested(Self::neg)?)));
        }
        let e = self.pm()?;
        if self.take("^") {
            return Ok(bin(Op::Pow, e, self.nested(Self::neg)?));
        }
        Ok(e)
    }
    fn pm(&mut self) -> Result<Expr, FormulaError> {
        let e = self.postfix()?;
        if self.take("±") {
            return Ok(bin(Op::Pm, e, self.postfix()?));
        }
        Ok(e)
    }
    fn postfix(&mut self) -> Result<Expr, FormulaError> {
        let mut e = self.primary()?;
        let mut n = 0;
        loop {
            n += 1;
            if n > MAX_DEPTH {
                return err(self.at(), format!("nested deeper than {MAX_DEPTH}"));
            }
            if self.take("[") {
                let i = self.nested(Self::or)?;
                self.expect("]")?;
                e = Expr::Index(Box::new(e), Box::new(i));
            } else if self.take(".") {
                let at = self.at();
                let Tok::Word(name) = self.peek().clone() else {
                    return err(at, "expected a name after `.`");
                };
                self.pos += 1;
                e = if self.take("(") {
                    let mut args = vec![e];
                    self.args(&mut args)?;
                    Expr::Call {
                        name,
                        args,
                        method: true,
                    }
                } else if let Expr::Name(sheet) = e {
                    Expr::Field(sheet, name)
                } else {
                    return err(at, "only `Sheet.Column` or `.method()` may follow `.`");
                };
            } else {
                return Ok(e);
            }
        }
    }
    /// Arguments after `(`, up to and including `)`.
    fn args(&mut self, v: &mut Vec<Expr>) -> Result<(), FormulaError> {
        if self.take(")") {
            return Ok(());
        }
        loop {
            v.push(self.nested(Self::or)?);
            if v.len() > MAX_ARGS {
                return err(self.at(), format!("more than {MAX_ARGS} arguments"));
            }
            if !self.take(",") {
                return self.expect(")");
            }
        }
    }
    fn primary(&mut self) -> Result<Expr, FormulaError> {
        let at = self.at();
        let t = self.peek().clone();
        if t != Tok::End {
            self.pos += 1;
        }
        match t {
            Tok::Num(n) => Ok(Expr::Num(n)),
            Tok::Text(t) => Ok(Expr::Text(t)),
            Tok::Word(w) if w == "true" || w == "false" => Ok(Expr::Bool(w == "true")),
            Tok::Word(w) if matches!(w.as_str(), "and" | "or" | "not") => err(at, format!("unexpected `{w}`")),
            Tok::Word(name) => {
                if !self.take("(") {
                    return Ok(Expr::Name(name));
                }
                let mut args = Vec::new();
                self.args(&mut args)?;
                Ok(Expr::Call {
                    name,
                    args,
                    method: false,
                })
            }
            Tok::Sym("(") => {
                let e = self.nested(Self::or)?;
                self.expect(")")?;
                Ok(e)
            }
            Tok::Sym(s) => err(at, format!("unexpected `{s}`")),
            Tok::End => err(at, "the formula ends too early"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn precedence_and_forms() {
        // 1 - 2 - 3 is (1 - 2) - 3.
        let Expr::Bin(Op::Sub, l, _) = parse("1 - 2 - 3").unwrap() else {
            panic!()
        };
        assert!(matches!(*l, Expr::Bin(Op::Sub, ..)));
        assert!(matches!(parse("a + b * c >= 2").unwrap(), Expr::Bin(Op::Ge, ..)));
        assert!(
            matches!(parse("10 ± 0.1 ^ 2").unwrap(), Expr::Bin(Op::Pow, l, _) if matches!(*l, Expr::Bin(Op::Pm, ..)))
        );
        assert!(matches!(
            parse("Runs.Rate.max()").unwrap(),
            Expr::Call { method: true, .. }
        ));
        assert!(matches!(parse("Runs.Rate[-1]").unwrap(), Expr::Index(..)));
        assert_eq!(
            parse("not true or false").unwrap(),
            parse("(not true) or false").unwrap()
        );
    }

    #[test]
    fn problems_have_positions_and_nesting_is_capped() {
        assert_eq!(parse("Cold = 5").unwrap_err().at, 5);
        assert_eq!(parse("1 +").unwrap_err().at, 3);
        for bad in ["", "(1", "1 2", "a.", "a.b.c", "'x", "or 1", "f(1,)", "é$", "5parsec"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        for deep in [
            "(".repeat(500),
            "-".repeat(500),
            "not ".repeat(500),
            "2^".repeat(500),
            "1+".repeat(500),
        ] {
            assert!(parse(&format!("{deep}1")).is_err());
        }
        assert!(parse(&format!("a{}", "[0]".repeat(500))).is_err());
        assert!(parse(&" ".repeat(MAX_LEN + 1)).is_err());
    }
}
