//! File: crates/nxdb/tests/body_code.rs
//!
//! Purpose: NXDB-58.3 (plan section 2.16): every nexus-embodb EMB-3 code graph test (crates/nexus-embodb/tests/
//! codegraph.rs) mirrored on the NXDB code graph with the same fixtures and expected answers (edits journaled in a
//! body), plus the NXDB parts: the edit history in the hash-chained journal (verify, history at a moment), undo
//! bytes checked against the journal, the undo budget, the stored index (reopen, log, damage), and roots kept apart.
//!
//! Security tests: CWE-22 (`..`, absolute, drive and stream paths refused), CWE-59 (linked files / folders not
//! indexed or edited; link at the index path refused), CWE-367 (replace refused after a concurrent change; undo
//! refused after a later change), CWE-400 (oversized replacement refused; undo budget), NIST SI-7 (damaged undo
//! bytes never written back; damaged index ignored), NIST AU-2 (a read-only body refuses the edit before the file
//! is touched).

use std::path::{Path, PathBuf};

use nxdb::body::Body;
use nxdb::body_code::{safe_rel, CodeGraph};
use nxdb::codescan::{scan, Lang};

/// A temp folder removed when the guard drops.
struct Tmp(PathBuf);

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(name: &str) -> Tmp {
    let d = std::env::temp_dir().join(format!("nxdb-code-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    Tmp(d)
}

/// A body in its own temp folder.
fn body(name: &str) -> (Tmp, Body) {
    let d = std::env::temp_dir().join(format!("nxdb-code-body-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let b = Body::create(&d).unwrap();
    (Tmp(d), b)
}

fn write(root: &Path, rel: &str, text: &str) {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, text).unwrap();
}

const RUST: &str = r##"//! module doc { not a brace
use std::fmt;

/// A thing.
pub struct Thing {
    pub name: String,
}

impl Thing {
    pub fn new(name: &str) -> Self {
        let s = "a } brace in a string { ";
        let r = r#"raw } "quote" {"#;
        let c = '}';
        Thing { name: format!("{name}{s}{r}{c}") }
    }

    fn helper<'a>(&'a self) -> &'a str {
        /* block } comment */ &self.name
    }
}

impl fmt::Display for Thing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.name)
    }
}

pub(crate) async fn run(t: Thing) -> [u8; 4] {
    let _ = Thing::new("x");
    [0; 4]
}

const LIMIT: usize = 4;
"##;

const PY: &str = r#"import os

class Greeter:
    """Docstring with def fake(): inside."""

    def __init__(self, name):
        self.name = name

    def greet(self,
              loud=False):
        msg = "def not_a_function():"
        return msg.upper() if loud else msg

def top():
    g = Greeter("x")
    return g.greet()
"#;

const TS: &str = r#"// comment with function fake() {
export interface Shape { area(): number }
export class Circle implements Shape {
  constructor(private r: number) {}
  area(): number {
    const s = "}";
    return Math.PI * this.r * this.r;
  }
}
export const double = (x: number) => {
  return x * 2;
};
export function main() {
  return new Circle(double(1)).area();
}
"#;

const GO: &str = r#"package main

type Point struct {
	X, Y int
}

func (p *Point) Norm() int {
	s := "}"
	_ = s
	return p.X + p.Y
}

func main() {
	p := Point{1, 2}
	_ = p.Norm()
}
"#;

/// EMB-16 study fixes (docs/research/emb16-treesitter-study.md): regex literals and nested template
/// literals hide braces; only a value that IS a function counts as one; object-literal method shorthand is
/// found outside classes while block-opening calls are not.
const JS_FIXES: &str = r##"const re = /[{]+/g;
const tpl = `a ${`b ${ {x: 1}.x }`} c {`;
const lazyView = lazy(() => import("./v"));
const pick = (m) => {
  return m;
};
export const api = {
  async start(id: string): Promise<void> {
    return run(id);
  },
  stop() {
    return 1;
  },
};
describe("suite", () => {
  it("case", async () => {
    expect(f(1)).toBe(2);
  });
});
useEffect(() => {
  tick();
}, []);
function after() {
  return re.test("{") ? 1 : 2;
}
class Panel extends Base {
  constructor(private readonly s: number = 1) {}
  override render() {
    return this.s;
  }
  pause() { this.on = false; }
  handler = () => {
    return 0;
  };
}
"##;

#[test]
fn scans_rust() {
    let syms = scan("a.rs", RUST.as_bytes(), Lang::Rust);
    let h: Vec<(&str, &str)> = syms.iter().map(|s| (s.handle.as_str(), s.kind.as_str())).collect();
    assert!(h.contains(&("a.rs:Thing", "struct")), "{h:?}");
    assert!(h.contains(&("a.rs:Thing::new", "method")), "{h:?}");
    assert!(h.contains(&("a.rs:Thing::helper", "method")), "{h:?}");
    assert!(h.contains(&("a.rs:Thing::fmt", "method")), "{h:?}");
    assert!(h.contains(&("a.rs:run", "fn")), "{h:?}");
    assert!(h.contains(&("a.rs:LIMIT", "const")), "{h:?}");
    let new = syms.iter().find(|s| s.handle == "a.rs:Thing::new").unwrap();
    let text = &RUST[new.start_byte..new.end_byte];
    assert!(
        text.trim_start().starts_with("pub fn new") && text.ends_with('}'),
        "{text}"
    );
    assert!(
        text.contains("Thing { name"),
        "brace in string/raw/char must not end the fn early: {text}"
    );
    let run = syms.iter().find(|s| s.name == "run").unwrap();
    assert!(RUST[run.start_byte..run.end_byte].ends_with("[0; 4]\n}"));
}

#[test]
fn scans_python_ts_go() {
    let py = scan("g.py", PY.as_bytes(), Lang::Python);
    let names: Vec<&str> = py.iter().map(|s| s.handle.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "g.py:Greeter",
            "g.py:Greeter::__init__",
            "g.py:Greeter::greet",
            "g.py:top"
        ]
    );
    let greet = &py[2];
    assert!(PY[greet.start_byte..greet.end_byte].ends_with("else msg"));
    assert_eq!(py[0].end_line, 12);

    let ts = scan("c.ts", TS.as_bytes(), Lang::Js);
    let names: Vec<(&str, &str)> = ts.iter().map(|s| (s.handle.as_str(), s.kind.as_str())).collect();
    for want in [
        ("c.ts:Shape", "interface"),
        ("c.ts:Circle", "class"),
        ("c.ts:Circle::area", "method"),
        ("c.ts:double", "function"),
        ("c.ts:main", "function"),
    ] {
        assert!(names.contains(&want), "{want:?} missing in {names:?}");
    }
    assert!(!names.iter().any(|n| n.0.contains("fake")));

    let go = scan("m.go", GO.as_bytes(), Lang::Go);
    let names: Vec<(&str, &str)> = go.iter().map(|s| (s.handle.as_str(), s.kind.as_str())).collect();
    assert_eq!(
        names,
        vec![
            ("m.go:Point", "type"),
            ("m.go:Point::Norm", "method"),
            ("m.go:main", "func")
        ]
    );
    assert!(GO[go[1].start_byte..go[1].end_byte].ends_with("p.X + p.Y\n}"));
}

#[test]
fn js_study_fixes() {
    let syms = scan("f.ts", JS_FIXES.as_bytes(), Lang::Js);
    let names: Vec<(&str, &str)> = syms.iter().map(|s| (s.handle.as_str(), s.kind.as_str())).collect();
    for want in [
        ("f.ts:pick", "function"),
        ("f.ts:start", "method"),
        ("f.ts:stop", "method"),
        ("f.ts:after", "function"),
        ("f.ts:Panel::constructor", "method"),
        ("f.ts:Panel::render", "method"),
        ("f.ts:Panel::pause", "method"),
    ] {
        assert!(names.contains(&want), "{want:?} missing in {names:?}");
    }
    for not in ["lazyView", "describe", "it", "useEffect", "expect", "re", "tpl"] {
        assert!(
            !names.iter().any(|n| n.0 == format!("f.ts:{not}")),
            "{not} wrongly found in {names:?}"
        );
    }
    let after = syms.iter().find(|s| s.handle == "f.ts:after").unwrap();
    assert!(JS_FIXES[after.start_byte..after.end_byte].trim_end().ends_with("2;\n}"));
}

/// EMB-PC-3 (Windows PC, 2026-12-09) mirrored: CRLF stays CRLF, LF stays LF, backslash handles and paths work, a
/// missing file is an error, undo restores the exact bytes.
#[test]
fn line_endings_backslashes_and_missing_files() {
    let root = tmp("crlf");
    let (_bt, mut b) = body("crlf");
    let crlf = "pub fn double(x: i32) -> i32 {\r\n    x * 2\r\n}\r\n\r\npub fn keep() {}\r\n";
    write(&root.0, "src/util.rs", crlf);
    write(&root.0, "src/lf.rs", "fn one() -> i32 {\n    1\n}\n");
    let mut g = CodeGraph::open(&root.0, None).unwrap();
    g.index().unwrap();
    let r = g.read("src\\util.rs:double").unwrap();
    assert!(r.text.contains("\r\n"));
    assert_eq!(g.outline("src\\util.rs").unwrap().len(), 2);
    let e = g
        .replace(
            &mut b,
            "src\\util.rs:double",
            &r.symbol.sha256,
            "pub fn double(x: i32) -> i32 {\n    x + x\n}",
        )
        .unwrap();
    let after = std::fs::read(root.0.join("src/util.rs")).unwrap();
    let n_crlf = after.windows(2).filter(|w| w == b"\r\n").count();
    let n_lf = after.iter().filter(|&&c| c == b'\n').count();
    assert_eq!(n_crlf, n_lf, "no bare LF in a CRLF file");
    assert!(String::from_utf8_lossy(&after).contains("x + x"));
    g.undo(&mut b, e.edit).unwrap();
    assert_eq!(std::fs::read(root.0.join("src/util.rs")).unwrap(), crlf.as_bytes());
    let r = g.read("src/lf.rs:one").unwrap();
    g.replace(
        &mut b,
        "src/lf.rs:one",
        &r.symbol.sha256,
        "fn one() -> i32 {\r\n    2\r\n}",
    )
    .unwrap();
    assert!(!std::fs::read(root.0.join("src/lf.rs")).unwrap().contains(&b'\r'));
    assert!(g.outline("src/nope.rs").is_err());
}

#[test]
fn outline_find_read_refs_replace_undo() {
    let root = tmp("edit");
    let (_bt, mut b) = body("edit");
    write(&root.0, "src/a.rs", RUST);
    write(&root.0, "py/g.py", PY);
    write(&root.0, "target/skip.rs", "fn skipped() {}");
    write(&root.0, ".hidden/skip.rs", "fn hidden() {}");
    let mut g = CodeGraph::open(&root.0, None).unwrap();
    let st = g.index().unwrap();
    assert_eq!(st.files, 2);
    assert!(g.find("skipped", 10).unwrap().is_empty() && g.find("hidden", 10).unwrap().is_empty());
    assert_eq!(
        g.outline("src/a.rs").unwrap().len(),
        8,
        "struct, 2 impls, 3 methods, fn, const"
    );
    assert_eq!(g.find("new", 10).unwrap().len(), 1);
    let refs = g.refs("Thing", 100).unwrap();
    assert!(refs.iter().any(|(p, l)| p == "src/a.rs" && *l == 29), "{refs:?}");
    assert!(!refs.iter().any(|(_, l)| *l == 5), "definition line is not a reference");
    let callers = g.callers("Thing", 100).unwrap();
    assert_eq!(callers.len(), refs.len());
    let at29 = callers.iter().find(|c| c.line == 29).unwrap();
    assert!(at29.in_symbol.is_some(), "{at29:?}");
    assert!(at29.text.contains("Thing"), "{at29:?}");
    assert_eq!(g.callers("", 10).unwrap_err(), "bad_name");

    let r = g.read("src/a.rs:Thing::helper").unwrap();
    assert!(r.text.contains("fn helper"));
    let new_text = "fn helper<'a>(&'a self) -> &'a str {\n        self.name.as_str()\n    }";
    assert_eq!(
        g.replace(&mut b, "src/a.rs:Thing::helper", &"0".repeat(64), new_text)
            .unwrap_err(),
        "changed_since"
    );
    let e = g
        .replace(&mut b, "src/a.rs:Thing::helper", &r.symbol.sha256, new_text)
        .unwrap();
    let on_disk = std::fs::read_to_string(root.0.join("src/a.rs")).unwrap();
    assert!(on_disk.contains("self.name.as_str()") && !on_disk.contains("block } comment"));
    assert!(
        on_disk.contains("pub fn new") && on_disk.contains("impl fmt::Display"),
        "rest of file untouched"
    );
    assert_eq!(e.symbol.unwrap().handle, "src/a.rs:Thing::helper");
    assert!(std::fs::read_dir(root.0.join("src")).unwrap().all(|d| !d
        .unwrap()
        .file_name()
        .to_string_lossy()
        .contains(".tmp")));
    g.undo(&mut b, e.edit).unwrap();
    assert_eq!(std::fs::read_to_string(root.0.join("src/a.rs")).unwrap(), RUST);
    assert_eq!(g.undo(&mut b, e.edit).unwrap_err(), "already_undone");
}

#[test]
fn concurrent_change_refused_and_stale_read_refreshed() {
    let root = tmp("race");
    let (_bt, mut b) = body("race");
    write(&root.0, "m.go", GO);
    let mut g = CodeGraph::open(&root.0, None).unwrap();
    g.index().unwrap();
    let r = g.read("m.go:main").unwrap();
    std::fs::write(root.0.join("m.go"), GO.replace("_ = p.Norm()", "println(p.Norm())")).unwrap();
    assert_eq!(
        g.replace(&mut b, "m.go:main", &r.symbol.sha256, "func main() {}")
            .unwrap_err(),
        "changed_since"
    );
    let r2 = g.read("m.go:main").unwrap();
    assert!(r2.text.contains("println"));
    let e = g
        .replace(&mut b, "m.go:main", &r2.symbol.sha256, "func main() {\n\tprintln(1)\n}")
        .unwrap();
    std::fs::write(root.0.join("m.go"), "package main\n").unwrap();
    assert_eq!(g.undo(&mut b, e.edit).unwrap_err(), "changed_since");
}

#[test]
fn root_confinement() {
    for bad in [
        "../x.rs",
        "/etc/passwd",
        "a/../../x.rs",
        "",
        "./a.rs",
        "..\\x.rs",
        "src\\..\\..\\x.rs",
        "C:\\Windows\\win.ini",
        "C:/Windows/win.ini",
        "\\\\?\\C:\\x.rs",
        "a.rs:stream",
    ] {
        assert!(safe_rel(bad).is_err(), "{bad} must be refused");
    }
    assert!(safe_rel("src/a.rs").is_ok());
    assert_eq!(safe_rel("src\\a.rs").unwrap(), safe_rel("src/a.rs").unwrap());
    let root = tmp("confine");
    let (_bt, mut b) = body("confine");
    write(&root.0, "ok.rs", "fn ok() {}\n");
    #[cfg(unix)]
    {
        let outside = tmp("outside");
        write(&outside.0, "secret.rs", "fn secret() {}\n");
        std::os::unix::fs::symlink(outside.0.join("secret.rs"), root.0.join("link.rs")).unwrap();
        std::os::unix::fs::symlink(&outside.0, root.0.join("linkdir")).unwrap();
        let mut g = CodeGraph::open(&root.0, None).unwrap();
        assert_eq!(
            g.index().unwrap().files,
            1,
            "symlinked files and folders are not indexed"
        );
        assert!(g.find("secret", 10).unwrap().is_empty());
        assert!(g.outline("../outside/secret.rs").is_err());
        // A link planted at the index path is refused (CWE-59).
        let idx = root.0.join("idx.nxdbp");
        std::os::unix::fs::symlink(outside.0.join("secret.rs"), &idx).unwrap();
        assert_eq!(CodeGraph::open(&root.0, Some(&idx)).unwrap_err(), "bad_store");
        std::fs::remove_file(&idx).unwrap();
    }
    let mut g = CodeGraph::open(&root.0, None).unwrap();
    g.index().unwrap();
    let r = g.read("ok.rs:ok").unwrap();
    assert_eq!(
        g.replace(&mut b, "ok.rs:ok", &r.symbol.sha256, &"x".repeat((1 << 20) + 1))
            .unwrap_err(),
        "bad_text"
    );
    assert_eq!(
        g.replace(&mut b, "ok.rs:ok", &r.symbol.sha256, "").unwrap_err(),
        "bad_text"
    );
}

// ------------------------------------------------------------------------------------------- NXDB-only parts

/// Every edit and undo is a journal record: verify replays them and checks the kept undo bytes; the body at a
/// moment before the edit has no edit; the journal names the root by hash, never by its path.
#[test]
fn edits_live_in_the_body_journal() {
    let root = tmp("journal");
    let (bt, mut b) = body("journal");
    write(&root.0, "src/a.rs", RUST);
    let mut g = CodeGraph::open(&root.0, None).unwrap();
    g.index().unwrap();
    let before_t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    std::thread::sleep(std::time::Duration::from_millis(5));
    let r = g.read("src/a.rs:run").unwrap();
    let e = g
        .replace(
            &mut b,
            "src/a.rs:run",
            &r.symbol.sha256,
            "pub(crate) async fn run(t: Thing) -> [u8; 4] {\n    [1; 4]\n}",
        )
        .unwrap();
    assert_eq!(e.edit, 1);
    assert_eq!(b.status().unwrap().code_edits, 1);
    let rec = b.code_edits().unwrap().get(1).unwrap().clone();
    assert_eq!(rec.root, g.root_id());
    assert_eq!((rec.path.as_str(), rec.handle.as_str()), ("src/a.rs", "src/a.rs:run"));
    assert!(!rec.undone);
    g.undo(&mut b, 1).unwrap();
    assert!(b.code_edits().unwrap().get(1).unwrap().undone);
    let v = Body::verify(&bt.0).unwrap();
    assert_eq!((v.records, v.undo_files_checked, v.undo_files_expired), (2, 1, 0));
    drop(b);
    // Reopen: the edit history comes back from the journal; after a fold, from the checkpoint.
    let mut b = Body::open_rw(&bt.0).unwrap();
    assert!(b.code_edits().unwrap().get(1).unwrap().undone);
    b.fold().unwrap();
    drop(b);
    let b = Body::open(&bt.0).unwrap();
    assert_eq!(b.code_edits().unwrap().len(), 1);
    let past = Body::history_at(&bt.0, before_t).unwrap();
    assert!(
        past.code_edits().unwrap().is_empty(),
        "the body before the edit has no edit"
    );
    // Privacy: no absolute root path in any body file.
    let root_s = root.0.canonicalize().unwrap().to_string_lossy().into_owned();
    for e in std::fs::read_dir(&bt.0).unwrap().flatten() {
        if e.file_type().unwrap().is_file() {
            let bytes = std::fs::read(e.path()).unwrap();
            assert!(
                !String::from_utf8_lossy(&bytes).contains(&root_s),
                "{:?} names the root",
                e.path()
            );
        }
    }
}

/// Undo bytes changed on disk are never written back, and verify reports them; dropped ones answer
/// `undo_expired`; a read-only body refuses an edit before the file is touched.
#[test]
fn undo_bytes_are_checked_budgeted_and_read_only_bodies_refuse() {
    let root = tmp("undo");
    let (bt, mut b) = body("undo");
    write(&root.0, "m.go", GO);
    let mut g = CodeGraph::open(&root.0, None).unwrap();
    g.index().unwrap();
    let r = g.read("m.go:main").unwrap();
    let e = g
        .replace(&mut b, "m.go:main", &r.symbol.sha256, "func main() {\n\tprintln(1)\n}")
        .unwrap();
    let kept = bt.0.join("code-before").join(format!("{:020}.before", e.edit));
    let good = std::fs::read(&kept).unwrap();
    assert_eq!(good, GO.as_bytes());
    let mut bad = good.clone();
    bad[0] ^= 1;
    std::fs::write(&kept, &bad).unwrap();
    let edited = std::fs::read(root.0.join("m.go")).unwrap();
    assert_eq!(g.undo(&mut b, e.edit).unwrap_err(), "undo_damaged");
    assert_eq!(
        std::fs::read(root.0.join("m.go")).unwrap(),
        edited,
        "nothing written back"
    );
    assert!(Body::verify(&bt.0).unwrap_err().contains("undo bytes"));
    std::fs::write(&kept, &good).unwrap();
    assert!(Body::verify(&bt.0).is_ok());

    // Budget: with room for one file, the older edit's bytes are dropped.
    b.set_undo_budget(GO.len() as u64 + 10);
    let r = g.read("m.go:Point::Norm").unwrap();
    let e2 = g
        .replace(
            &mut b,
            "m.go:Point::Norm",
            &r.symbol.sha256,
            "func (p *Point) Norm() int {\n\treturn 0\n}",
        )
        .unwrap();
    assert_eq!(g.undo(&mut b, e.edit).unwrap_err(), "undo_expired");
    let v = Body::verify(&bt.0).unwrap();
    assert_eq!((v.undo_files_checked, v.undo_files_expired), (1, 1));
    g.undo(&mut b, e2.edit).unwrap();
    drop(b);

    // Read-only body: refused before the file changes; nothing journaled.
    let mut ro = Body::open(&bt.0).unwrap();
    let now = std::fs::read(root.0.join("m.go")).unwrap();
    let r = g.read("m.go:main").unwrap();
    assert_eq!(
        g.replace(&mut ro, "m.go:main", &r.symbol.sha256, "func main() {}")
            .unwrap_err(),
        "read_only"
    );
    assert_eq!(std::fs::read(root.0.join("m.go")).unwrap(), now);
    assert_eq!(ro.code_edits().unwrap().len(), 2);
}

/// An edit made through one root cannot be undone through another (the journal keeps roots apart).
#[test]
fn another_roots_edit_is_unknown() {
    let (r1, r2) = (tmp("root1"), tmp("root2"));
    let (_bt, mut b) = body("roots");
    write(&r1.0, "m.go", GO);
    write(&r2.0, "m.go", GO);
    let mut g1 = CodeGraph::open(&r1.0, None).unwrap();
    let mut g2 = CodeGraph::open(&r2.0, None).unwrap();
    g1.index().unwrap();
    g2.index().unwrap();
    let r = g1.read("m.go:main").unwrap();
    let e = g1
        .replace(&mut b, "m.go:main", &r.symbol.sha256, "func main() {}")
        .unwrap();
    assert_eq!(g2.undo(&mut b, e.edit).unwrap_err(), "unknown_edit");
    assert_ne!(g1.root_id(), g2.root_id());
    g1.undo(&mut b, e.edit).unwrap();
}

/// The stored index: reopen answers without re-indexing; an edit reaches the log and survives reopen; a damaged
/// partition is ignored (rebuilt by the next index); a torn log line is ignored.
#[test]
fn stored_index_reopens_logs_and_ignores_damage() {
    let root = tmp("store");
    let st = tmp("store-idx");
    let (_bt, mut b) = body("store");
    write(&root.0, "src/a.rs", RUST);
    write(&root.0, "m.go", GO);
    let idx = st.0.join("code.nxdbp");
    let stats = {
        let mut g = CodeGraph::open(&root.0, Some(&idx)).unwrap();
        g.index().unwrap()
    };
    let mut g = CodeGraph::open(&root.0, Some(&idx)).unwrap();
    let s2 = g.stats();
    assert_eq!(
        (s2.files, s2.symbols, s2.refs),
        (stats.files, stats.symbols, stats.refs)
    );
    assert_eq!(g.find("helper", 10).unwrap().len(), 1);
    // An edit that renames a function reaches the log.
    let r = g.read("m.go:main").unwrap();
    g.replace(&mut b, "m.go:main", &r.symbol.sha256, "func start() {\n\tprintln(1)\n}")
        .unwrap();
    drop(g);
    let lp = st.0.join("code.nxdbp.log");
    assert!(std::fs::metadata(&lp).unwrap().len() > 0);
    let g = CodeGraph::open(&root.0, Some(&idx)).unwrap();
    assert_eq!(g.find("start", 10).unwrap().len(), 1);
    assert!(g.find("main", 10).unwrap().is_empty());
    drop(g);
    // Torn log line: ignored (the file it names is re-indexed on its next read).
    let mut log = std::fs::read(&lp).unwrap();
    log.pop();
    std::fs::write(&lp, &log).unwrap();
    let mut g = CodeGraph::open(&root.0, Some(&idx)).unwrap();
    assert!(g.find("start", 10).unwrap().is_empty(), "torn line not applied");
    assert!(
        g.read("m.go:main").is_err(),
        "the stale handle is refreshed away on read"
    );
    drop(g);
    // NXDB-58.3b: a damaged block is met by the answer that reads it (`index_damaged`, nothing from it is used).
    // NXDB-58.3c: an edit meets it too, before anything is written (the file is untouched, nothing journaled);
    // index() rebuilds the store.
    let mut g = CodeGraph::open(&root.0, Some(&idx)).unwrap();
    g.index().unwrap();
    drop(g);
    let mut p = std::fs::read(&idx).unwrap();
    let at = p
        .windows(6)
        .position(|w| w == b"helper")
        .expect("symbol names are in the index data");
    p[at] ^= 0x20;
    std::fs::write(&idx, &p).unwrap();
    let mut g = CodeGraph::open(&root.0, Some(&idx)).unwrap();
    assert!(g.lazy(), "the block indexes still verify");
    assert_eq!(g.stats().files, 2, "counts come from the verified manifest");
    assert_eq!(g.outline("src/a.rs").unwrap_err(), "index_damaged");
    assert_eq!(g.read("src/a.rs:Thing::helper").unwrap_err(), "index_damaged");
    let go_before = std::fs::read(root.0.join("m.go")).unwrap();
    let edits = b.code_edits().unwrap().len();
    let r = g.replace(&mut b, "m.go:main", &"0".repeat(64), "func main() {}");
    assert_eq!(r.unwrap_err(), "index_damaged", "the edit reads the damaged block");
    assert_eq!(std::fs::read(root.0.join("m.go")).unwrap(), go_before, "file untouched");
    assert_eq!(b.code_edits().unwrap().len(), edits, "nothing journaled");
    assert!(
        g.lazy(),
        "the store is still read lazily, and answers index_damaged where damaged"
    );
    assert_eq!(g.index().unwrap().files, 2);
    assert_eq!(CodeGraph::open(&root.0, Some(&idx)).unwrap().stats().files, 2);
    // Damage in a block index (its hash is in the manifest): met when that index is first read.
    let mut p = std::fs::read(&idx).unwrap();
    let at = p
        .windows(8)
        .position(|w| w == b"NXDBKB3\n")
        .expect("a keyed-block segment")
        + 20;
    p[at] ^= 0x01;
    std::fs::write(&idx, &p).unwrap();
    let mut g = CodeGraph::open(&root.0, Some(&idx)).unwrap();
    assert!(g.lazy(), "block indexes are read on first use");
    assert_eq!(
        g.outline("src/a.rs").unwrap_err(),
        "index_damaged",
        "files/kb is the first segment"
    );
    assert_eq!(g.index().unwrap().files, 2);
    assert_eq!(
        CodeGraph::open(&root.0, Some(&idx))
            .unwrap()
            .outline("m.go")
            .unwrap()
            .len(),
        3,
        "rebuilt"
    );
    // An index built for another root is not used for this one (it would answer with the other root's symbols).
    let other = tmp("store-other");
    write(&other.0, "lib.py", "def other():\n    return 1\n");
    let g = CodeGraph::open(&other.0, Some(&idx)).unwrap();
    assert_eq!(g.stats().files, 0, "another root's index is ignored");
    assert!(g.find("helper", 10).unwrap().is_empty());
}

/// Findings of 2026-12-26, 39: `--index FILE` wrote over any file at that path, and removed `FILE.next`. Only a free
/// path, an empty file or an index of ours, also a damaged one, is written now.
#[test]
fn a_file_that_is_no_code_index_is_never_replaced() {
    let root = tmp("foreign");
    let st = tmp("foreign-idx");
    write(&root.0, "src/a.rs", RUST);
    let idx = st.0.join("notes");
    let part = |p: &Path, text: &[u8]| {
        let mut w = nxdb::partition::PartitionWriter::create(p, 1 << 16, 4096).unwrap();
        let kind = nxdb::partition::SegmentKind::Table;
        w.add_segment("docs", kind, Default::default(), &mut &text[..], text.len() as u64)
            .unwrap();
        w.finish().unwrap();
    };
    for end in ["", ".log", ".delta", ".next"] {
        let f = st.0.join(format!("notes{end}"));
        // A document, and a partition of a store whose text speaks of the index format.
        std::fs::write(&f, "my notes\n").unwrap();
        assert_eq!(
            CodeGraph::open(&root.0, Some(&idx)).unwrap_err(),
            "not_a_code_index",
            "{end}"
        );
        assert_eq!(std::fs::read(&f).unwrap(), b"my notes\n", "{end}");
        std::fs::remove_file(&f).unwrap();
        part(&f, br#"{"code_format":"nxdb-codegraph-v2"}"#);
        let had = std::fs::read(&f).unwrap();
        assert_eq!(
            CodeGraph::open(&root.0, Some(&idx)).unwrap_err(),
            "not_a_code_index",
            "{end}"
        );
        assert_eq!(std::fs::read(&f).unwrap(), had, "{end}");
        std::fs::remove_file(&f).unwrap();
    }
    // A list of checksums begins as the log does, and a short number could be the start of one: neither is ours.
    let log = st.0.join("notes.log");
    let sums = format!("{}  doc.txt\n", "0123456789abcdef".repeat(4));
    for text in [sums.as_str(), &sums[..64], "42"] {
        std::fs::write(&log, text).unwrap();
        assert_eq!(
            CodeGraph::open(&root.0, Some(&idx)).unwrap_err(),
            "not_a_code_index",
            "{text}"
        );
        assert_eq!(std::fs::read_to_string(&log).unwrap(), text);
    }
    std::fs::remove_file(&log).unwrap();
    // An empty file (as `mktemp` makes) is free to use, and an index of ours is written again, also when it is damaged.
    std::fs::write(&idx, "").unwrap();
    assert_eq!(CodeGraph::open(&root.0, Some(&idx)).unwrap().index().unwrap().files, 1);
    let mut b = std::fs::read(&idx).unwrap();
    let cut = b.len() / 2;
    b.truncate(cut);
    std::fs::write(&idx, &b).unwrap();
    let mut g = CodeGraph::open(&root.0, Some(&idx)).unwrap();
    assert!(!g.indexed());
    g.index().unwrap();
    assert!(CodeGraph::open(&root.0, Some(&idx)).unwrap().indexed());
    // Beside an index, the first entry of the log may be cut short by a crash.
    for cut in [10, 64, 68] {
        std::fs::write(&log, &format!("{} {{\"path\":\"src/a.rs\"", "ab".repeat(32))[..cut]).unwrap();
        assert!(CodeGraph::open(&root.0, Some(&idx)).unwrap().indexed(), "{cut}");
    }
    std::fs::write(&log, &sums).unwrap();
    assert_eq!(CodeGraph::open(&root.0, Some(&idx)).unwrap_err(), "not_a_code_index");
}

/// Asserts every answer of `a` and `b` is the same over `files` (outline, find, refs, callers, stats, read).
fn assert_same(a: &mut CodeGraph, b: &mut CodeGraph, files: &[String]) {
    assert_eq!(a.stats(), b.stats());
    let mut names = std::collections::BTreeSet::new();
    let mut handles = Vec::new();
    for f in files {
        let (x, y) = (a.outline(f).unwrap(), b.outline(f).unwrap());
        assert_eq!(x, y, "outline {f}");
        for s in x {
            names.insert(s.name.clone());
            handles.push(s.handle.clone());
        }
    }
    names.extend(["Thing", "fmt", "self", "nothing_here"].map(String::from));
    for n in &names {
        assert_eq!(a.find(n, 500).unwrap(), b.find(n, 500).unwrap(), "find {n}");
        assert_eq!(a.find(n, 1).unwrap(), b.find(n, 1).unwrap(), "find {n} limit 1");
        assert_eq!(a.refs(n, 2000).unwrap(), b.refs(n, 2000).unwrap(), "refs {n}");
        assert_eq!(a.refs(n, 3).unwrap(), b.refs(n, 3).unwrap(), "refs {n} limit 3");
        assert_eq!(a.callers(n, 2000).unwrap(), b.callers(n, 2000).unwrap(), "callers {n}");
    }
    for h in &handles {
        assert_eq!(a.read(h).unwrap(), b.read(h).unwrap(), "read {h}");
    }
    // A file's record key (`path:`) and unknown handles are no symbols, on both sides.
    for h in ["m.go:", "src/a.rs:", "src/a.rs:Nope", "nope.rs:x"] {
        assert_eq!(a.read(h).unwrap_err(), "unknown_symbol", "{h}");
        assert_eq!(b.read(h).unwrap_err(), "unknown_symbol", "{h}");
    }
    assert_eq!(a.find("", 5).unwrap_err(), "bad_name");
    assert_eq!(a.refs("", 5).unwrap_err(), "bad_name");
    assert_eq!(a.refs(&"x".repeat(257), 5).unwrap_err(), "bad_name");
}

/// NXDB-58.3b: a stored index opened lazily answers exactly as the index in memory, before and after edits that
/// reach the log (the log is an overlay on the stored blocks), and keeps answering lazily through edits
/// (NXDB-58.3c).
#[test]
fn lazy_store_answers_as_the_index_in_memory() {
    let root = tmp("lazy");
    let st = tmp("lazy-idx");
    let (_bt, mut b) = body("lazy");
    write(&root.0, "src/a.rs", RUST);
    write(&root.0, "py/g.py", PY);
    write(&root.0, "web/c.ts", TS);
    write(&root.0, "m.go", GO);
    // Shared names across files, so names span files and blocks.
    for i in 0..40 {
        let text = format!(
            "fn f{}() -> i32 {{ helper{}() + {} }}\nfn helper{}() -> i32 {{ f{}() }}\n",
            i % 7,
            i % 5,
            i,
            i % 5,
            (i + 1) % 7
        );
        write(&root.0, &format!("gen/x{i:02}.rs"), &text);
    }
    // A name defined in 150 files and used 1,500 times: its definitions and uses span several pages.
    for i in 0..150 {
        let uses: String = (0..10).map(|k| format!("    let _v{k} = common();\n")).collect();
        write(
            &root.0,
            &format!("many/m{i:03}.rs"),
            &format!("fn common() -> i32 {{ {i} }}\nfn user{i}() {{\n{uses}}}\n"),
        );
    }
    let idx = st.0.join("code.nxdbp");
    let mut mem = CodeGraph::open(&root.0, None).unwrap();
    mem.index().unwrap();
    {
        let mut g = CodeGraph::open(&root.0, Some(&idx)).unwrap();
        g.index().unwrap();
    }
    let lazy = CodeGraph::open(&root.0, Some(&idx)).unwrap();
    assert!(lazy.lazy());
    let files: Vec<String> = {
        let mut v: Vec<String> = (0..40).map(|i| format!("gen/x{i:02}.rs")).collect();
        v.extend((0..150).map(|i| format!("many/m{i:03}.rs")));
        v.extend(["src/a.rs", "py/g.py", "web/c.ts", "m.go"].map(String::from));
        v
    };
    let mut lazy = lazy;
    assert_same(&mut lazy, &mut mem, &files);
    assert!(lazy.lazy(), "reads never decode the whole index");

    // Edits through a stored graph reach the log; a lazy reopen applies them as an overlay.
    {
        let mut g = CodeGraph::open(&root.0, Some(&idx)).unwrap();
        let r = g.read("gen/x03.rs:f3").unwrap();
        g.replace(
            &mut b,
            "gen/x03.rs:f3",
            &r.symbol.sha256,
            "fn renamed() -> i32 { helper3() + helper3() }",
        )
        .unwrap();
        let r = g.read("m.go:main").unwrap();
        g.replace(&mut b, "m.go:main", &r.symbol.sha256, "func main() {\n\tf3()\n}")
            .unwrap();
        // The same file edited twice: the last log entry wins.
        let r = g.read("gen/x03.rs:helper3").unwrap();
        g.replace(
            &mut b,
            "gen/x03.rs:helper3",
            &r.symbol.sha256,
            "fn helper3() -> i32 { renamed() }",
        )
        .unwrap();
        // A file in the middle of `common`'s pages leaves its definitions and uses.
        let r = g.read("many/m075.rs:common").unwrap();
        g.replace(
            &mut b,
            "many/m075.rs:common",
            &r.symbol.sha256,
            "fn uncommon() -> i32 { 75 }",
        )
        .unwrap();
        let r = g.read("many/m075.rs:user75").unwrap();
        g.replace(&mut b, "many/m075.rs:user75", &r.symbol.sha256, "fn user75() {}")
            .unwrap();
        assert!(g.lazy(), "edits keep the index lazy (NXDB-58.3c)");
    }
    assert!(std::fs::metadata(st.0.join("code.nxdbp.log")).unwrap().len() > 0);
    let mut over = CodeGraph::open(&root.0, Some(&idx)).unwrap();
    assert!(over.lazy());
    let mut whole = CodeGraph::open(&root.0, Some(&idx)).unwrap();
    whole.bench().unwrap();
    assert!(!whole.lazy(), "bench decodes the index");
    assert_same(&mut over, &mut whole, &files);
    assert_eq!(over.find("renamed", 10).unwrap().len(), 1);
    assert_eq!(over.find("common", 500).unwrap().len(), 149);
    assert_eq!(over.refs("common", 2000).unwrap().len(), 1490);
    assert!(over
        .refs("common", 2000)
        .unwrap()
        .iter()
        .all(|(p, _)| p != "many/m075.rs"));
    assert!(over.find("f3", 10).unwrap().iter().all(|s| s.path != "gen/x03.rs"));
    assert!(over.lazy());
}

/// NXDB-58.3c: edits on a lazily opened index (replace, undo, files changed on disk and read again) give the same
/// index, log lines and answers as the same edits on the index in memory, and keep the index lazy. The names a
/// file's new references point to come from the stored name keys, plus the overlay's own definitions, minus the
/// ones the overlay took away: a name whose only definition an edit removed is no reference any more, and a name
/// whose remaining definitions sit past the first page of its list still is.
#[test]
fn lazy_edits_match_edits_on_the_whole_index() {
    edit_sequence("le", false);
}

/// NXDB-58.3c: the same edits with the log folded away after every line (into the delta partition while it stays
/// under a quarter of the base, else into a new base) give the same answers as the index in memory at every step,
/// and a lazy reopen of base + delta + log answers the same.
#[test]
fn delta_folds_answer_as_the_whole_index() {
    edit_sequence("df", true);
}

/// The edit sequence of the two tests above. `fold`: fold the lazy side's log after every line (the logs then
/// differ, so the answers are compared at every step instead).
fn edit_sequence(tag: &str, fold: bool) {
    let fill = |root: &Path| {
        // Files no edit touches, so the base stays larger than the delta (a fold then writes the delta).
        for i in 0..400 {
            let body: String = (0..12)
                .map(|k| format!("fn fill{i}_{k}() -> i32 {{ {k} }}\n"))
                .collect();
            write(root, &format!("fill/f{i:03}.rs"), &body);
        }
        write(root, "src/a.rs", RUST);
        write(root, "m.go", GO);
        write(root, "solo/a.rs", "fn lonely() -> i32 { 1 }\n");
        write(root, "solo/b.rs", "fn user() -> i32 { 0 }\n");
        // `twice` is defined in 66 files: its definitions fill two pages (64 per page).
        for i in 0..66 {
            write(
                root,
                &format!("p/f{i:02}.rs"),
                &format!("fn twice() -> i32 {{ {i} }}\nfn own{i}() {{ twice(); }}\n"),
            );
        }
    };
    let (ra, rb) = (tmp(&format!("{tag}-a")), tmp(&format!("{tag}-b")));
    let (sa, sb) = (tmp(&format!("{tag}-a-idx")), tmp(&format!("{tag}-b-idx")));
    fill(&ra.0);
    fill(&rb.0);
    let (ia, ib) = (sa.0.join("code.nxdbp"), sb.0.join("code.nxdbp"));
    CodeGraph::open(&ra.0, Some(&ia)).unwrap().index().unwrap();
    CodeGraph::open(&rb.0, Some(&ib)).unwrap().index().unwrap();
    let mut l = CodeGraph::open(&ra.0, Some(&ia)).unwrap();
    let mut m = CodeGraph::open(&rb.0, Some(&ib)).unwrap();
    m.bench().unwrap();
    if fold {
        l.set_log_fold_bytes(1);
    }
    assert!(l.lazy() && !m.lazy());
    let (_ta, mut bl) = body(&format!("{tag}-a"));
    let (_tb, mut bm) = body(&format!("{tag}-b"));
    let mut files: Vec<String> = (0..66).map(|i| format!("p/f{i:02}.rs")).collect();
    files.extend(
        [
            "src/a.rs",
            "m.go",
            "solo/a.rs",
            "solo/b.rs",
            "fill/f000.rs",
            "fill/f001.rs",
            "fill/f077.rs",
            "fill/f149.rs",
            "fill/f399.rs",
        ]
        .map(String::from),
    );
    let delta = sa.0.join("code.nxdbp.delta");
    let mut deltas = 0;
    let logs = (sa.0.join("code.nxdbp.log"), sb.0.join("code.nxdbp.log"));
    // One replace on both sides; the two logs must stay byte for byte the same.
    let edit = |g: &mut CodeGraph, b: &mut Body, h: &str, text: &str| -> u64 {
        let r = g.read(h).unwrap();
        g.replace(b, h, &r.symbol.sha256, text).unwrap().edit
    };
    let mut check = |l: &mut CodeGraph, m: &mut CodeGraph, step: &str| {
        assert_eq!(l.stats(), m.stats(), "{step}");
        if fold {
            // The log is folded after every line: the delta holds the edits.
            assert!(!logs.0.exists(), "{step}: log folded");
            deltas += usize::from(delta.exists());
            assert_same(l, m, &files);
        } else {
            assert_eq!(
                std::fs::read(&logs.0).unwrap(),
                std::fs::read(&logs.1).unwrap(),
                "{step}: same log lines"
            );
        }
        assert!(l.lazy(), "{step}: edits keep the index lazy");
    };

    // The only definition of `lonely` leaves; a later edit that names it keeps no reference to it.
    let gone_l = edit(&mut l, &mut bl, "solo/a.rs:lonely", "fn gone() -> i32 { 1 }");
    let gone_m = edit(&mut m, &mut bm, "solo/a.rs:lonely", "fn gone() -> i32 { 1 }");
    check(&mut l, &mut m, "lonely removed");
    // An edit of another file: its fold must carry the old delta's hidden names (`lonely`) into the new delta.
    edit(&mut l, &mut bl, "fill/f000.rs:fill0_0", "fn fill0_0() -> i32 { 7 }");
    edit(&mut m, &mut bm, "fill/f000.rs:fill0_0", "fn fill0_0() -> i32 { 7 }");
    check(&mut l, &mut m, "another file edited");
    let text = "fn user() -> i32 { lonely() + gone() + twice() }";
    edit(&mut l, &mut bl, "solo/b.rs:user", text);
    edit(&mut m, &mut bm, "solo/b.rs:user", text);
    check(&mut l, &mut m, "user names lonely, gone, twice");
    assert!(l.refs("lonely", 10).unwrap().is_empty());
    assert_eq!(l.refs("gone", 10).unwrap(), vec![("solo/b.rs".to_string(), 1)]);
    assert!(l.refs("twice", 100).unwrap().contains(&("solo/b.rs".to_string(), 1)));

    // The files on the first page of `twice`'s definitions stop defining it (changed on disk, read again): the
    // definitions left are on the second page.
    for (g, root) in [(&mut l, &ra.0), (&mut m, &rb.0)] {
        for i in 0..64 {
            write(
                root,
                &format!("p/f{i:02}.rs"),
                &format!("fn once() -> i32 {{ {i} }}\nfn own{i}() {{ twice(); }}\n"),
            );
            g.read(&format!("p/f{i:02}.rs:own{i}")).unwrap();
        }
    }
    check(&mut l, &mut m, "first page of twice re-read");
    assert_eq!(l.find("twice", 500).unwrap().len(), 2);
    let text = "fn user() -> i32 { twice() + once() }";
    edit(&mut l, &mut bl, "solo/b.rs:user", text);
    edit(&mut m, &mut bm, "solo/b.rs:user", text);
    check(&mut l, &mut m, "user names twice (second page) and once (overlay)");
    assert!(l.refs("twice", 100).unwrap().contains(&("solo/b.rs".to_string(), 1)));
    assert!(l.refs("once", 100).unwrap().contains(&("solo/b.rs".to_string(), 1)));

    // Undo brings `lonely` back (defined by the overlay); then no `twice` is left anywhere.
    l.undo(&mut bl, gone_l).unwrap();
    m.undo(&mut bm, gone_m).unwrap();
    check(&mut l, &mut m, "undo");
    for (g, root) in [(&mut l, &ra.0), (&mut m, &rb.0)] {
        for i in 64..66 {
            write(root, &format!("p/f{i:02}.rs"), &format!("fn own{i}() {{ twice(); }}\n"));
            g.read(&format!("p/f{i:02}.rs:own{i}")).unwrap();
        }
    }
    let text = "fn user() -> i32 { lonely() + twice() }";
    edit(&mut l, &mut bl, "solo/b.rs:user", text);
    edit(&mut m, &mut bm, "solo/b.rs:user", text);
    check(&mut l, &mut m, "lonely back, twice gone");
    assert_eq!(l.refs("lonely", 10).unwrap(), vec![("solo/b.rs".to_string(), 1)]);
    assert!(l.refs("twice", 100).unwrap().iter().all(|(p, _)| p != "solo/b.rs"));
    assert_same(&mut l, &mut m, &files);
    assert!(l.lazy());
    // Many files in the delta, so its segments span several blocks and a fold writes most of them back as they are:
    // a delta file that then loses names must leave none of its old keys in a block written back.
    for (g, root) in [(&mut l, &ra.0), (&mut m, &rb.0)] {
        for i in 1..150 {
            let text = format!("fn fill{i}_0() -> i32 {{ 0 }}\nfn extra{i}() -> i32 {{ fill{i}_0() }}\n");
            write(root, &format!("fill/f{i:03}.rs"), &text);
            g.read(&format!("fill/f{i:03}.rs:fill{i}_0")).unwrap();
        }
    }
    check(&mut l, &mut m, "149 fill files re-read");
    edit(&mut l, &mut bl, "fill/f077.rs:extra77", "fn other77() -> i32 { 1 }");
    edit(&mut m, &mut bm, "fill/f077.rs:extra77", "fn other77() -> i32 { 1 }");
    check(&mut l, &mut m, "a delta file loses a name");
    assert!(l.find("extra77", 10).unwrap().is_empty());
    assert!(l.refs("fill77_0", 10).unwrap().is_empty());
    assert_eq!(l.find("other77", 10).unwrap().len(), 1);
    if fold {
        assert!(deltas >= 8, "most folds wrote the delta ({deltas})");
    }

    // A lazy reopen reads base + delta and replays the log: the same answers.
    let mut again = CodeGraph::open(&ra.0, Some(&ia)).unwrap();
    assert!(again.lazy());
    assert_same(&mut again, &mut m, &files);

    // A name longer than the stored name keys (256 bytes) is answered from the whole index.
    let long = "n".repeat(300);
    let text = format!("fn user() -> i32 {{ {long}() }}");
    edit(&mut l, &mut bl, "solo/b.rs:user", &text);
    edit(&mut m, &mut bm, "solo/b.rs:user", &text);
    if fold {
        // Decoded for the long name, then the fold after the line wrote a new base and read it lazily again.
        assert!(l.lazy() && !delta.exists() && !logs.0.exists());
    } else {
        assert!(!l.lazy(), "decoded for the long name");
        assert_eq!(std::fs::read(&logs.0).unwrap(), std::fs::read(&logs.1).unwrap());
    }
    assert_same(&mut l, &mut m, &files);
}

/// NXDB-58.3c: the delta partition's crash order, staleness and damage. A log left next to a delta that already
/// holds its lines (a crash between writing the delta and removing the log) replays to the same index; a delta
/// written over another base (a crash between writing a new base and removing the delta) is ignored; a damaged
/// delta is never used (the store answers `index_damaged` or not at all until `index` rebuilds it and removes the
/// delta); a link planted at the delta path is refused.
#[test]
fn delta_crash_order_staleness_and_damage() {
    let root = tmp("dc");
    let st = tmp("dc-idx");
    let (_bt, mut b) = body("dc");
    for i in 0..200 {
        let text: String = (0..12)
            .map(|k| format!("fn fill{i}_{k}() -> i32 {{ {k} }}\n"))
            .collect();
        write(&root.0, &format!("fill/f{i:03}.rs"), &text);
    }
    write(&root.0, "solo/a.rs", "fn lonely() -> i32 { 1 }\n");
    write(&root.0, "solo/b.rs", "fn user() -> i32 { 0 }\n");
    let idx = st.0.join("code.nxdbp");
    let (lp, dp) = (st.0.join("code.nxdbp.log"), st.0.join("code.nxdbp.delta"));
    CodeGraph::open(&root.0, Some(&idx)).unwrap().index().unwrap();
    let edit = |g: &mut CodeGraph, b: &mut Body, h: &str, text: &str| {
        let r = g.read(h).unwrap();
        g.replace(b, h, &r.symbol.sha256, text).unwrap();
    };
    type Answers = (nxdb::body_code::IndexStats, Vec<String>, Vec<(String, usize)>, usize);
    let answers = |g: &mut CodeGraph| -> Answers {
        let found = g.find("gone", 10).unwrap().into_iter().map(|s| s.handle).collect();
        (
            g.stats(),
            found,
            g.refs("gone", 10).unwrap(),
            g.outline("solo/b.rs").unwrap().len(),
        )
    };

    // One edit stays in the log; the next one folds both lines into the delta.
    let mut g = CodeGraph::open(&root.0, Some(&idx)).unwrap();
    edit(&mut g, &mut b, "solo/a.rs:lonely", "fn gone() -> i32 { 1 }");
    let old_log = std::fs::read(&lp).unwrap();
    g.set_log_fold_bytes(1);
    edit(&mut g, &mut b, "solo/b.rs:user", "fn user() -> i32 { gone() }");
    assert!(dp.exists() && !lp.exists(), "folded into the delta");
    let want = answers(&mut g);
    assert_eq!(want.2, vec![("solo/b.rs".to_string(), 1)]);
    drop(g);

    // A crash after the delta was written, before the log was removed: its lines replay to the same index.
    std::fs::write(&lp, &old_log).unwrap();
    let mut g = CodeGraph::open(&root.0, Some(&idx)).unwrap();
    assert!(g.lazy());
    assert_eq!(answers(&mut g), want);
    drop(g);
    std::fs::remove_file(&lp).unwrap();

    // A delta of an earlier base: ignored (the new base holds the files as they are now).
    let old_delta = std::fs::read(&dp).unwrap();
    write(&root.0, "solo/b.rs", "fn user() -> i32 { 0 }\n");
    let mut g = CodeGraph::open(&root.0, Some(&idx)).unwrap();
    g.index().unwrap();
    assert!(g.lazy() && !dp.exists(), "a new base removes the delta");
    let fresh = answers(&mut g);
    assert!(fresh.2.is_empty(), "solo/b.rs no longer names gone");
    drop(g);
    std::fs::write(&dp, &old_delta).unwrap();
    let mut g = CodeGraph::open(&root.0, Some(&idx)).unwrap();
    assert_eq!(answers(&mut g), fresh, "the stale delta is not used");
    // The next fold replaces it with a delta of this base.
    g.set_log_fold_bytes(1);
    edit(&mut g, &mut b, "solo/b.rs:user", "fn user() -> i32 { gone() }");
    let want = answers(&mut g);
    assert_eq!(want.2, vec![("solo/b.rs".to_string(), 1)]);
    drop(g);
    let mut g = CodeGraph::open(&root.0, Some(&idx)).unwrap();
    assert_eq!(answers(&mut g), want, "the new delta is used");
    drop(g);

    // A damaged delta is never used: a byte flipped in its data answers index_damaged where it is read (the
    // answers that do not read it stay right; a whole decode reads it all); a cut file does not open, so the store
    // is not used at all.
    let good = std::fs::read(&dp).unwrap();
    let first = good
        .windows(4)
        .position(|w| w == b"gone")
        .expect("the delta holds the name");
    let last = good.windows(4).rposition(|w| w == b"gone").unwrap();
    for at in [first, last] {
        let mut bad = good.clone();
        bad[at] ^= 0x20;
        std::fs::write(&dp, &bad).unwrap();
        match CodeGraph::open(&root.0, Some(&idx)) {
            Ok(mut g) if g.lazy() => {
                let got = [
                    g.find("gone", 10).map(|v| v.len() == 1),
                    g.refs("gone", 10).map(|v| v.len() == 1),
                    g.outline("solo/a.rs").map(|v| v.len() == 1),
                    g.bench().map(|r| r.files == 202),
                ];
                let damaged = Err("index_damaged".to_string());
                assert!(
                    got.iter().all(|r| r == &Ok(true) || r == &damaged),
                    "byte {at}: {got:?}"
                );
                assert!(got.contains(&damaged), "byte {at}: the damage is met: {got:?}");
            }
            Ok(g) => assert_eq!(g.stats().files, 0, "store not used"),
            Err(e) => panic!("open: {e}"),
        }
    }
    std::fs::write(&dp, &good[..good.len() / 2]).unwrap();
    let mut g = CodeGraph::open(&root.0, Some(&idx)).unwrap();
    assert!(!g.lazy());
    assert_eq!(g.stats().files, 0, "a delta that does not open leaves the store unused");
    assert_eq!(g.index().unwrap().files, 202);
    assert!(!dp.exists(), "index removes the damaged delta");
    drop(g);

    // SECURITY: a link at the delta path is refused, as at the index and log paths (CWE-59).
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.0.join("solo/a.rs"), &dp).unwrap();
        assert_eq!(CodeGraph::open(&root.0, Some(&idx)).unwrap_err(), "bad_store");
        std::fs::remove_file(&dp).unwrap();
    }
}

/// The generation attribute `key` of the partition at `p`.
fn gen_of(p: &Path, key: &str) -> String {
    nxdb::partition::PartitionReader::open(p).unwrap().manifest().attrs[key].clone()
}

/// NXDB-58.3d: once the delta passes a quarter of the base, a new base is built in the background from the base and
/// delta files while edits go on, and swapped in by a later fold, by `finish_background` or when the graph is
/// dropped: every answer stays the same as the whole index's before, during and after; a build overtaken by a new
/// base is dropped; a build left by a process that ended is dropped at open; a link at its path is refused; with
/// the background off the edit that passes the quarter writes the new base itself.
#[test]
fn background_base_swaps_in_with_the_same_answers() {
    let fill = |root: &Path| {
        for i in 0..40 {
            let text: String = (0..6).map(|k| format!("fn f{i}_{k}() -> i32 {{ {k} }}\n")).collect();
            write(root, &format!("m/f{i:02}.rs"), &text);
        }
        write(root, "solo/u.rs", "fn user() -> i32 { f0_0() }\n");
    };
    let (ra, rb) = (tmp("bg-a"), tmp("bg-b"));
    let (sa, sb) = (tmp("bg-a-idx"), tmp("bg-b-idx"));
    fill(&ra.0);
    fill(&rb.0);
    let (ia, ib) = (sa.0.join("code.nxdbp"), sb.0.join("code.nxdbp"));
    let (da, na) = (sa.0.join("code.nxdbp.delta"), sa.0.join("code.nxdbp.next"));
    CodeGraph::open(&ra.0, Some(&ia)).unwrap().index().unwrap();
    CodeGraph::open(&rb.0, Some(&ib)).unwrap().index().unwrap();
    let mut l = CodeGraph::open(&ra.0, Some(&ia)).unwrap();
    let mut m = CodeGraph::open(&rb.0, Some(&ib)).unwrap();
    m.bench().unwrap();
    l.set_log_fold_bytes(1);
    let files: Vec<String> = (0..40)
        .map(|i| format!("m/f{i:02}.rs"))
        .chain(["solo/u.rs".to_string()])
        .collect();
    // Rewrites file i on both sides (renaming one function, so names leave and arrive) and reads it again.
    let step = |l: &mut CodeGraph, m: &mut CodeGraph, i: usize, round: usize| {
        let text: String = (0..6)
            .map(|k| match k {
                0 => format!("fn f{i}_0_r{round}() -> i32 {{ f0_1() }}\n"),
                _ => format!("fn f{i}_{k}() -> i32 {{ f0_1() + {k} }}\n"),
            })
            .collect();
        for (g, root) in [(&mut *l, &ra.0), (&mut *m, &rb.0)] {
            write(root, &format!("m/f{i:02}.rs"), &text);
            g.read(&format!("m/f{i:02}.rs:f{i}_1")).unwrap();
        }
    };

    // Edit files until a fold passes a quarter of the base and starts a build.
    let base0 = gen_of(&ia, "code_gen");
    let mut i = 1;
    while !l.building() {
        assert!(i < 40, "the delta passed a quarter of the base");
        step(&mut l, &mut m, i, 1);
        i += 1;
    }
    // While it runs (or before it is swapped in): base + delta + log answer, the base is still the old one.
    assert_eq!(gen_of(&ia, "code_gen"), base0);
    assert!(da.exists());
    assert_same(&mut l, &mut m, &files);
    // The next fold swaps it in: a new base, built from that base and delta; the log goes into a fresh delta.
    step(&mut l, &mut m, i, 1);
    assert!(!l.building() && !na.exists());
    let base1 = gen_of(&ia, "code_gen");
    assert_ne!(base1, base0);
    assert!(!da.exists() || gen_of(&da, "base_gen") == base1);
    assert!(l.lazy());
    assert_same(&mut l, &mut m, &files);
    let mut again = CodeGraph::open(&ra.0, Some(&ia)).unwrap();
    assert_same(&mut again, &mut m, &files);
    drop(again);

    // Round 2: a build waited for and swapped in by `finish_background`.
    let mut j = 1;
    while !l.building() {
        assert!(j < 40, "a second build started");
        step(&mut l, &mut m, j, 2);
        j += 1;
    }
    l.finish_background().unwrap();
    assert!(!l.building() && !na.exists() && !da.exists());
    assert_ne!(gen_of(&ia, "code_gen"), base1);
    assert_same(&mut l, &mut m, &files);

    // Round 3: a build overtaken by `index` (a new base written now) is dropped.
    let mut k = 1;
    while !l.building() {
        assert!(k < 40, "a third build started");
        step(&mut l, &mut m, k, 3);
        k += 1;
    }
    l.index().unwrap();
    m.index().unwrap();
    m.bench().unwrap();
    assert!(!l.building() && !na.exists() && !da.exists());
    assert_same(&mut l, &mut m, &files);

    // Round 4: the graph dropped while building: it waits for the build and swaps it in.
    let mut n = 1;
    while !l.building() {
        assert!(n < 40, "a fourth build started");
        step(&mut l, &mut m, n, 4);
        n += 1;
    }
    let before = gen_of(&ia, "code_gen");
    drop(l);
    assert!(!na.exists() && !da.exists());
    assert_ne!(gen_of(&ia, "code_gen"), before);
    let mut l = CodeGraph::open(&ra.0, Some(&ia)).unwrap();
    assert_same(&mut l, &mut m, &files);

    // A build left by a process that ended before swapping it in is dropped at open; a link there is refused.
    std::fs::copy(&ia, &na).unwrap();
    drop(l);
    let mut l = CodeGraph::open(&ra.0, Some(&ia)).unwrap();
    assert!(!na.exists());
    assert_same(&mut l, &mut m, &files);
    drop(l);
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&ia, &na).unwrap();
        assert_eq!(CodeGraph::open(&ra.0, Some(&ia)).unwrap_err(), "bad_store");
        std::fs::remove_file(&na).unwrap();
    }

    // With the background off, the edit that passes the quarter writes the new base itself.
    let mut l = CodeGraph::open(&ra.0, Some(&ia)).unwrap();
    l.set_log_fold_bytes(1);
    l.set_background_base(false);
    let start = gen_of(&ia, "code_gen");
    let mut q = 1;
    while gen_of(&ia, "code_gen") == start {
        assert!(q < 40, "a new base was written");
        step(&mut l, &mut m, q, 5);
        assert!(!l.building() && !na.exists());
        q += 1;
    }
    assert!(!da.exists() && l.lazy());
    assert_same(&mut l, &mut m, &files);
}

/// C13 of 2026-12-22: `nxdb code find ROOT NAME` without `--index` said `[]` with exit code 0, and so did a named index
/// that was missing, damaged or of another folder. "No such symbol" must only be said by an index that was read.
#[test]
fn code_commands_without_a_usable_index_never_say_that_nothing_is_there() {
    let t = tmp("cli");
    let (root, other, empty) = (t.0.join("root"), t.0.join("other"), t.0.join("empty"));
    write(
        &root,
        "src/lib.rs",
        "pub fn add(a: u8) -> u8 {\n    a\n}\n\npub fn twice(a: u8) -> u8 {\n    add(a) + add(a)\n}\n",
    );
    write(&other, "b.py", "def other():\n    pass\n");
    std::fs::create_dir_all(&empty).unwrap();
    let at = |n: &str| t.0.join(n).to_str().unwrap().to_string();
    let nxdb = |args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_nxdb"))
            .arg("code")
            .args(args)
            .output()
            .unwrap();
        let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
        (out.status.code().unwrap(), text(&out.stdout), text(&out.stderr))
    };
    let r = root.to_str().unwrap();
    // Without an index the folder is read for this one answer, and nothing is written.
    for (cmd, arg, want) in [
        ("find", "add", "src/lib.rs"),
        ("refs", "add", "src/lib.rs"),
        ("callers", "add", "twice"),
        ("outline", "src/lib.rs", "twice"),
        ("read", "src/lib.rs:add", "pub fn add"),
    ] {
        let (code, out, err) = nxdb(&[cmd, r, arg]);
        assert!(code == 0 && out.contains(want), "{cmd}: {code} {out} {err}");
    }
    let (code, out, _) = nxdb(&["bench", r]);
    assert!(code == 0 && !out.contains("\"files\": 0"), "{out}");
    assert_eq!(std::fs::read_dir(&t.0).unwrap().count(), 3, "no index was written");

    // An index that cannot answer is an error that names the command to run.
    std::fs::write(at("junk.idx"), [7u8; 5000]).unwrap();
    assert_eq!(
        nxdb(&["index", other.to_str().unwrap(), "--index", &at("other.idx")]).0,
        0
    );
    for f in ["missing.idx", "junk.idx", "other.idx"] {
        let (code, out, err) = nxdb(&["find", r, "add", "--index", &at(f)]);
        assert!(code == 1 && out.is_empty(), "{f}: {code} {out}");
        assert!(err.contains(f) && err.contains("nxdb code index"), "{f}: {err}");
    }
    // A usable one answers; for a folder without code an empty answer is right.
    assert_eq!(nxdb(&["index", r, "--index", &at("root.idx")]).0, 0);
    assert!(nxdb(&["find", r, "add", "--index", &at("root.idx")])
        .1
        .contains("src/lib.rs"));
    let e = empty.to_str().unwrap();
    assert_eq!(nxdb(&["index", e, "--index", &at("empty.idx")]).0, 0);
    let (code, out, _) = nxdb(&["find", e, "add", "--index", &at("empty.idx")]);
    assert_eq!((code, out.trim()), (0, "[]"));

    // `undo` with a new index file must not leave a file that looks like the index of the whole folder.
    let bd = at("body");
    drop(Body::create(Path::new(&bd)).unwrap());
    let shown: serde_json::Value = serde_json::from_str(&nxdb(&["read", r, "src/lib.rs:add"]).1).unwrap();
    let sha = shown["symbol"]["sha256"].as_str().unwrap().to_string();
    std::fs::write(at("new.txt"), "pub fn add(a: u8) -> u8 {\n    a + 0\n}").unwrap();
    let (code, out, err) = nxdb(&[
        "replace",
        r,
        "src/lib.rs:add",
        "--sha",
        &sha,
        "--text-file",
        &at("new.txt"),
        "--body",
        &bd,
    ]);
    assert!(code == 0, "{out} {err}");
    // A named index that is missing or of another folder is refused before anything is undone, and stays as it is.
    let other_idx = std::fs::read(at("other.idx")).unwrap();
    let edited = std::fs::read(root.join("src/lib.rs")).unwrap();
    for f in ["late.idx", "other.idx"] {
        let (code, _, err) = nxdb(&["undo", r, "1", "--body", &bd, "--index", &at(f)]);
        assert!(code == 1 && err.contains("nxdb code index"), "{f}: {code} {err}");
    }
    assert!(!Path::new(&at("late.idx")).exists());
    assert_eq!(std::fs::read(at("other.idx")).unwrap(), other_idx);
    assert_eq!(std::fs::read(root.join("src/lib.rs")).unwrap(), edited);
    // With the right index, and without one, the undo is done.
    let (code, _, err) = nxdb(&["undo", r, "1", "--body", &bd, "--index", &at("root.idx")]);
    assert!(code == 0, "{err}");
    assert!(std::fs::read(root.join("src/lib.rs")).unwrap() != edited);

    // A file that was not read is named when the folder is indexed for one question.
    std::fs::write(root.join("src/big.rs"), "// x\n".repeat(500_000)).unwrap();
    let (code, out, err) = nxdb(&["find", r, "add"]);
    assert!(code == 0 && out.contains("src/lib.rs"), "{out}");
    assert!(err.contains("1 files were not read"), "{err}");
}
