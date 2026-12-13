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
    // NXDB-58.3b: a damaged block is met by the answer that reads it (`index_damaged`, nothing from it is used);
    // a write then drops the store (empty index, as a store that did not open) and index() rebuilds it.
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
    let r = g.replace(&mut b, "m.go:main", &"0".repeat(64), "func main() {}");
    assert_eq!(r.unwrap_err(), "index_damaged", "a write needs the whole index");
    assert!(!g.lazy());
    assert_eq!(g.stats().files, 0, "a damaged index is not used");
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

/// NXDB-58.3b: a stored index opened lazily answers exactly as the index in memory, before and after edits that
/// reach the log (the log is an overlay on the stored blocks), and keeps answering lazily until a write.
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
    // Compares every answer of `a` and `b` over the tree (outline, find, refs, callers, stats, read).
    let same = |a: &mut CodeGraph, b: &mut CodeGraph| {
        assert_eq!(a.stats(), b.stats());
        let mut names = std::collections::BTreeSet::new();
        let mut handles = Vec::new();
        for f in &files {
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
    };
    let mut lazy = lazy;
    same(&mut lazy, &mut mem);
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
        assert!(!g.lazy(), "a write decodes the index");
    }
    assert!(std::fs::metadata(st.0.join("code.nxdbp.log")).unwrap().len() > 0);
    let mut over = CodeGraph::open(&root.0, Some(&idx)).unwrap();
    assert!(over.lazy());
    let mut whole = CodeGraph::open(&root.0, Some(&idx)).unwrap();
    whole.bench().unwrap();
    assert!(!whole.lazy(), "bench decodes the index");
    same(&mut over, &mut whole);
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
