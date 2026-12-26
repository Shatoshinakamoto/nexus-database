// =============================================================================
// File: crates/nxdb/src/serve_consensus.rs
// Purpose: NXDB-58.W3 (ENW-3 consensus skills, EMB-45 consensus recipes; plan section 2.16) over the pack commons of
//          `nxdb serve --packs`: for each (app, app fingerprint, name) the step lists of distinct publishers (newest pack
//          per publisher) are compared, and an entry is listed only when at least k publishers have it. An entry is
//          `agreed` when at least k publishers published the SAME whole list; it then names one pack a reader can
//          fetch, verify and import under its own trust list.
//          Same inputs, comparison keys and answer fields as P2P-AI `embodied_consensus.go`, with a stricter and more
//          accurate rule (docs/research/nxdb58-network-records.md): the gateway compares position by position, so one
//          publisher with a longer list hides an agreement, and steps from different lists can add up to a list that
//          nobody published. Here whole lists are compared first; positions only describe a disagreement.
// Inputs:  packs already verified at publish (their content is still UNTRUSTED), kind / app / name filters.
// Outputs: [`Entry`]s: counts, step texts and one pack id; never publisher keys.
// Security controls:
//   - CWE-359 (k-anonymity): nothing is listed below k distinct publishers; answers carry no publisher keys. Distinct
//     keys can still be one person (Sybil): publishing is admin only and agreement is a signal, not trust (ENW-R4).
//   - CWE-345: pack bytes are re-hashed when read; steps are compared by SHA-256 over length-prefixed fields.
//   - CWE-345 (one answer for one set of packs): between two lists that equally many publishers published, and
//     between two steps with equally many votes at a position, the smaller one is shown, and "smaller" is decided
//     by what the steps say (the byte order of their fields, as in `embodied_consensus.go`), never by the order in
//     which this index read the packs. The answer is the same on every server and after every restart (NXDB-92).
//   - CWE-359: a pack whose recipes hold values (numbers, addresses) adds none of them (body_pack::check_recipes).
//   - CWE-400 / CWE-770: 200 entries per answer, 200 steps per list, a step index of at most 1 M distinct steps,
//     20 M references and 256 MiB of step fields; past that the answer is `index_full` (fail closed, never a partial
//     count).
// Dependencies: sha2, serde, serde_json (pinned); serve_packs.rs (files), serve_votes.rs (scores).
// =============================================================================

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use crate::body_pack::{self, Head, Pack, RecipesSegment};
use crate::{named_json, serve_packs, serve_votes};

/// Most entries in one answer.
pub const MAX_ENTRIES: usize = 200;
/// Longest step list compared (as P2P-AI).
pub const MAX_STEPS: usize = 200;
/// Longest step text shown (bytes).
const MAX_SHOW: usize = 160;
const MAX_DISTINCT: usize = 1_000_000;
const MAX_REFS: usize = 20_000_000;
/// Most bytes of step fields kept to order steps (CWE-770). A usual step takes about 150 bytes, so the count of
/// distinct steps is the bound that is reached first.
const MAX_KEY_BYTES: usize = 256 * 1024 * 1024;

/// What to compare.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Skills,
    Recipes,
}

/// One position of an entry's list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    pub n: usize,
    pub step: String,
    /// Publishers with this step at this position, out of `of`.
    pub agree: usize,
    pub of: usize,
    pub agreed: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub disputed: bool,
}

/// One skill or recipe at least k publishers have.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Entry {
    pub kind: Kind,
    pub app: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub app_fp: Option<String>,
    pub publishers: usize,
    /// Publishers whose whole list equals `steps`.
    pub agreeing: usize,
    /// `agreeing >= k`.
    pub agreed: bool,
    pub steps: Vec<Step>,
    pub k: usize,
    /// Mean replay score of the agreeing packs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    /// The best-scored pack that holds the agreed list (smallest id on a tie); only when `agreed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pack: Option<String>,
}

/// One skill or recipe of one pack; steps are numbers of [`Index::shows`].
struct Item {
    kind: Kind,
    app: String,
    name: String,
    fp: String,
    steps: Vec<u32>,
}

struct PackItems {
    publisher: String,
    created_at: i64,
    items: Vec<Item>,
}

/// Steps of the served packs, read once per pack (packs never change: the id is the hash of the bytes).
#[derive(Default)]
pub struct Index {
    packs: BTreeMap<String, PackItems>,
    /// Step hash -> its number; equal steps of different packs share one number and one text.
    numbers: HashMap<[u8; 32], u32>,
    shows: Vec<Box<str>>,
    /// Per step number: what decides which of two steps is the smaller one ([`Index::step_order`]).
    orders: Vec<Order>,
    /// Bytes of all `orders` keys, at most [`MAX_KEY_BYTES`].
    key_bytes: usize,
    refs: usize,
    /// The stamp of votes.json ([`serve_votes::scores_stamp`]) and the scores read from it.
    scores: Option<(serve_votes::Stamp, HashMap<String, f64>)>,
}

/// What orders one step among others. It is made from the step's content alone, so it is the same in every index,
/// whenever that index first read the step.
struct Order {
    /// The step's fields joined by a zero byte: the comparison key of P2P-AI `embodied_consensus.go`.
    key: Box<str>,
    /// The step hash. It decides between two different steps whose joined fields are the same bytes, which takes a
    /// zero byte inside a field (the gateway cannot tell such steps apart; the hash is over length-prefixed fields).
    hash: [u8; 32],
}

#[derive(Deserialize)]
struct SkillsIn {
    #[serde(default)]
    skills: Vec<SkillRow>,
}
#[derive(Deserialize)]
struct SkillRow {
    skill: SkillIn,
}
#[derive(Deserialize)]
struct SkillIn {
    app: String,
    name: String,
    steps: Vec<StepIn>,
}
#[derive(Deserialize)]
struct StepIn {
    action: ActionIn,
    #[serde(default)]
    expect_from: String,
    #[serde(default)]
    expect_to: String,
}
#[derive(Deserialize)]
struct ActionIn {
    kind: String,
    target: String,
}

/// `s` cut to at most `MAX_SHOW` bytes at a character boundary, control characters replaced (CWE-117).
fn show(s: &str) -> Box<str> {
    let mut end = s.len().min(MAX_SHOW);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].replace(char::is_control, " ").into()
}

impl Index {
    /// The number of a step of `kind` ("skill" or "recipe") with the compared `fields`; `text` is what an answer
    /// shows for it. Equal kind and fields give the same number. The numbers follow the order in which this index
    /// read the steps, so they say only whether two steps are equal: [`Index::step_order`] says which is smaller.
    ///
    /// # Errors
    /// `index_full` past [`MAX_DISTINCT`] steps or [`MAX_KEY_BYTES`] of fields.
    fn number(&mut self, kind: &str, fields: &[&str], text: &str) -> Result<u32, &'static str> {
        let mut h = Sha256::new();
        for p in std::iter::once(&kind).chain(fields) {
            // SECURITY: length-prefixed parts, so two different steps never hash the same text (CWE-345).
            h.update((p.len() as u64).to_le_bytes());
            h.update(p.as_bytes());
        }
        let d: [u8; 32] = h.finalize().into();
        if let Some(n) = self.numbers.get(&d) {
            return Ok(*n);
        }
        // The fields as the gateway joins them: the byte order of this text is the tie rule both servers share.
        let key = fields.join("\0");
        // SECURITY: both bounds are checked before anything is kept (CWE-770); a pack over them fails the whole
        // answer instead of being counted in part.
        if self.shows.len() >= MAX_DISTINCT || self.key_bytes + key.len() > MAX_KEY_BYTES {
            return Err("index_full");
        }
        let n = self.shows.len() as u32;
        self.key_bytes += key.len();
        self.numbers.insert(d, n);
        self.shows.push(show(text));
        self.orders.push(Order {
            key: key.into(),
            hash: d,
        });
        Ok(n)
    }

    /// Which of the steps numbered `a` and `b` is the smaller one: the byte order of their fields joined by a zero
    /// byte (the gateway's comparison key), then the step hash.
    ///
    /// # Security
    /// The order uses only what the two steps say. Two indexes that read the same packs in another order, a replica
    /// and a server after a restart all break a tie the same way (CWE-345). Two different steps never compare equal:
    /// their hashes differ.
    fn step_order(&self, a: u32, b: u32) -> std::cmp::Ordering {
        let (x, y) = (&self.orders[a as usize], &self.orders[b as usize]);
        x.key.as_bytes().cmp(y.key.as_bytes()).then_with(|| x.hash.cmp(&y.hash))
    }

    /// `lists` with every step number replaced by its rank among the steps of these lists in the order of
    /// [`Index::step_order`], and the step number of each rank. A list of ranks is smaller than another exactly when
    /// its steps are, so [`agreed_list`] can break its ties on plain numbers.
    fn ranked(&self, lists: &[&[u32]]) -> (Vec<Vec<u32>>, Vec<u32>) {
        let mut numbers: Vec<u32> = lists.iter().flat_map(|l| l.iter().copied()).collect();
        numbers.sort_unstable();
        numbers.dedup();
        numbers.sort_unstable_by(|a, b| self.step_order(*a, *b));
        let rank: HashMap<u32, u32> = numbers.iter().zip(0u32..).map(|(n, r)| (*n, r)).collect();
        let ranked = lists.iter().map(|l| l.iter().map(|n| rank[n]).collect()).collect();
        (ranked, numbers)
    }

    /// Reads one pack's skills and recipes. A segment that does not decode adds nothing.
    fn read(&mut self, raw: &[u8]) -> Result<Vec<Item>, &'static str> {
        let Ok(p) = serde_json::from_slice::<Pack>(raw) else {
            return Ok(Vec::new());
        };
        let Ok(h) = serde_json::from_str::<Head>(&p.head) else {
            return Ok(Vec::new());
        };
        let fp = |app: &str| {
            h.app_fps
                .iter()
                .find(|f| f.app == app)
                .map_or(String::new(), |f| format!("{}:{}", f.kind, f.value))
        };
        let mut out = Vec::new();
        // SECURITY: named fields only (NXDB-100): a list form was not looked at by the check for irreversible steps.
        if let Some(Ok(s)) = p
            .segments
            .get("skills")
            .map(|t| named_json::read::<SkillsIn>(t.as_bytes()))
        {
            for SkillRow { skill: s } in s.skills {
                if !serve_votes::valid_app(&s.app)
                    || !serve_votes::valid_app(&s.name)
                    || !(1..=MAX_STEPS).contains(&s.steps.len())
                {
                    continue;
                }
                let steps = s
                    .steps
                    .iter()
                    .map(|t| {
                        let a = &t.action;
                        self.number(
                            "skill",
                            &[&a.kind, &a.target, &t.expect_from, &t.expect_to],
                            &format!("{} {}", a.kind, a.target),
                        )
                    })
                    .collect::<Result<_, _>>()?;
                out.push(Item {
                    kind: Kind::Skills,
                    fp: fp(&s.app),
                    app: s.app,
                    name: s.name,
                    steps,
                });
            }
        }
        if let Some(Ok(s)) = p
            .segments
            .get("recipes")
            .map(|t| named_json::read::<RecipesSegment>(t.as_bytes()))
        {
            // SECURITY: recipes with values or malformed steps are never shown to others (CWE-359).
            if body_pack::check_recipes(&s, &h.apps).is_ok() {
                for r in s.recipes {
                    let steps = r
                        .steps
                        .iter()
                        .map(|t| {
                            let mut needs: Vec<&str> = t.needs.iter().map(String::as_str).collect();
                            needs.sort_unstable();
                            let cp = if t.checkpoint { "1" } else { "0" };
                            self.number("recipe", &[&t.text, &needs.join(","), cp], &t.text)
                        })
                        .collect::<Result<_, _>>()?;
                    let app = r.app.unwrap_or_default();
                    out.push(Item {
                        kind: Kind::Recipes,
                        fp: fp(&app),
                        app,
                        name: r.name,
                        steps,
                    });
                }
            }
        }
        Ok(out)
    }

    /// Reads the packs that are not in the index yet and drops those that are gone.
    fn refresh(&mut self, root: &Path) -> Result<(), &'static str> {
        let ids = serve_packs::ids(root);
        if self.packs.len() > ids.len() || !self.packs.keys().all(|k| ids.binary_search(k).is_ok()) {
            self.packs.retain(|k, _| ids.binary_search(k).is_ok());
            self.refs = self.packs.values().flat_map(|p| &p.items).map(|i| i.steps.len()).sum();
        }
        for id in ids {
            if self.packs.contains_key(&id) {
                continue;
            }
            // A pack without a readable summary is not listed either; a damaged one adds nothing (SI-7).
            let (Some(s), Ok(raw)) = (serve_packs::summary(root, &id), serve_packs::get(root, &id)) else {
                continue;
            };
            let items = self.read(&raw)?;
            let refs: usize = items.iter().map(|i| i.steps.len()).sum();
            if self.refs + refs > MAX_REFS {
                return Err("index_full");
            }
            self.refs += refs;
            self.packs.insert(
                id,
                PackItems {
                    publisher: s.publisher,
                    created_at: s.created_at,
                    items,
                },
            );
        }
        Ok(())
    }

    /// Reads the vote scores again when votes.json changed.
    fn rescore(&mut self, root: &Path) -> Result<(), &'static str> {
        // SECURITY: the stamp is taken BEFORE the scores are read and counts the vote files this process stored: a
        // vote stored in between, or one that leaves the file with the same length and time, is read on the next
        // call at the latest (CWE-367).
        let stamp = serve_votes::scores_stamp(root);
        if self.scores.as_ref().is_none_or(|(s, _)| *s != stamp) {
            self.scores = Some((stamp, serve_votes::scores(root)?));
        }
        Ok(())
    }

    /// The skills or recipes at least `k` (never below 3) distinct publishers have, most publishers first.
    ///
    /// # Errors
    /// `index_full`, `io` (unreadable votes file).
    pub fn consensus(
        &mut self,
        root: &Path,
        kind: Kind,
        app: Option<&str>,
        name: Option<&str>,
        k: usize,
    ) -> Result<Vec<Entry>, &'static str> {
        let k = k.max(serve_votes::MIN_WARN_K);
        self.refresh(root)?;
        self.rescore(root)?;
        // (app, name, fingerprint) -> publisher -> (created, pack id, item): the newest pack of each publisher,
        // the smallest id on a tie.
        type Members<'a> = HashMap<&'a str, (i64, &'a str, &'a Item)>;
        let mut groups: BTreeMap<(&str, &str, &str), Members<'_>> = BTreeMap::new();
        for (id, p) in &self.packs {
            for it in &p.items {
                if it.kind != kind || app.is_some_and(|a| a != it.app) || name.is_some_and(|n| n != it.name) {
                    continue;
                }
                let g = groups.entry((&it.app, &it.name, &it.fp)).or_default();
                let new = (p.created_at, id.as_str(), it);
                g.entry(&p.publisher)
                    .and_modify(|m| {
                        if new.0 > m.0 {
                            *m = new;
                        }
                    })
                    .or_insert(new);
            }
        }
        // SECURITY: nothing below k distinct publishers (k-anonymity, EMB-45 / ENW-3).
        let mut big: Vec<_> = groups.into_iter().filter(|(_, m)| m.len() >= k).collect();
        big.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(&b.0)));
        big.truncate(MAX_ENTRIES);
        let none = HashMap::new();
        let scores = self.scores.as_ref().map_or(&none, |(_, s)| s);
        Ok(big
            .into_iter()
            .map(|((app, name, fp), m)| {
                let own: Vec<&[u32]> = m.values().map(|x| x.2.steps.as_slice()).collect();
                // SECURITY: which of two equally supported lists (or steps) is shown is decided by what they say,
                // not by the order in which this index read the packs: the step numbers follow that order, so the
                // lists are compared by ranks in the content order instead (CWE-345, NXDB-92).
                let (ranked, numbers) = self.ranked(&own);
                let mut lists: Vec<&[u32]> = ranked.iter().map(Vec::as_slice).collect();
                lists.sort_unstable();
                let steps: Vec<u32> = agreed_list(&lists, k).iter().map(|r| numbers[*r as usize]).collect();
                let mut packs: Vec<(f64, &str)> = m
                    .values()
                    .filter(|x| x.2.steps == steps)
                    .map(|x| (scores.get(x.1).copied().unwrap_or(0.0), x.1))
                    .collect();
                packs.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(b.1)));
                let n = packs.len();
                let mean = packs.iter().map(|p| p.0).sum::<f64>() / n.max(1) as f64;
                Entry {
                    kind,
                    app: app.into(),
                    name: name.into(),
                    app_fp: (!fp.is_empty()).then(|| fp.into()),
                    publishers: own.len(),
                    agreeing: n,
                    agreed: n >= k,
                    steps: steps
                        .iter()
                        .enumerate()
                        .map(|(i, s)| {
                            let agree = own.iter().filter(|l| l.get(i) == Some(s)).count();
                            Step {
                                n: i + 1,
                                step: self.shows[*s as usize].to_string(),
                                agree,
                                of: own.len(),
                                agreed: agree >= k,
                                disputed: agree < k,
                            }
                        })
                        .collect(),
                    k,
                    score: (n > 0).then(|| (mean * 1000.0).round() / 1000.0),
                    pack: (n >= k).then(|| packs[0].1.to_string()),
                }
            })
            .collect())
    }
}

/// The list to show for sorted `lists`: the one most publishers published when at least `k` did, else the most common
/// step per position, where a list that already ended votes for ending. Ties go to the smaller list / step (ending
/// first), so the caller numbers the steps in the order that shall decide a tie ([`Index::ranked`]).
pub fn agreed_list(lists: &[&[u32]], k: usize) -> Vec<u32> {
    let mut best: (usize, &[u32]) = (0, &[]);
    for run in lists.chunk_by(|a, b| a == b) {
        if run.len() > best.0 {
            best = (run.len(), run[0]);
        }
    }
    if best.0 >= k {
        return best.1.to_vec();
    }
    let mut out = Vec::new();
    loop {
        let mut votes: BTreeMap<Option<u32>, usize> = BTreeMap::new();
        for l in lists {
            *votes.entry(l.get(out.len()).copied()).or_default() += 1;
        }
        let top = votes.values().max().copied().unwrap_or(0);
        match votes.into_iter().find(|(_, n)| *n == top) {
            Some((Some(s), _)) => out.push(s),
            _ => return out,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_lists_first_then_positions_with_an_end_vote() {
        let l = |v: &[&'static [u32]]| {
            let mut v = v.to_vec();
            v.sort_unstable();
            v
        };
        // One longer list does not hide five equal ones (the gateway's rule reports 0 agreeing here).
        let a = l(&[&[1, 2], &[1, 2], &[1, 2], &[1, 2], &[1, 2], &[1, 2, 3]]);
        assert_eq!(agreed_list(&a, 5), [1, 2]);
        // Three agree although the majority per position is elsewhere.
        let b = l(&[&[5, 6], &[5, 6], &[5, 6], &[1, 2], &[1, 3], &[1, 4], &[1, 7]]);
        assert_eq!(agreed_list(&b, 3), [5, 6]);
        // Nobody reaches k: positions, ending where most lists end.
        let c = l(&[&[1, 2], &[1, 3], &[1], &[1], &[9, 2, 4]]);
        assert_eq!(agreed_list(&c, 3), [1]);
        assert!(agreed_list(&[], 3).is_empty());
    }

    /// NXDB-92: the smaller of two steps is decided by their fields, whichever of them an index read first.
    #[test]
    fn the_order_of_two_steps_does_not_depend_on_which_was_read_first() {
        use std::cmp::Ordering::{Greater, Less};
        let apple = ["click", "button:Apple", "s0", "s1"];
        let banana = ["click", "button:Banana", "s0", "s1"];
        let (mut first, mut second) = (Index::default(), Index::default());
        let (a1, b1) = (
            first.number("skill", &apple, "").unwrap(),
            first.number("skill", &banana, "").unwrap(),
        );
        let (b2, a2) = (
            second.number("skill", &banana, "").unwrap(),
            second.number("skill", &apple, "").unwrap(),
        );
        // The numbers follow the order of reading ...
        assert!(a1 < b1 && b2 < a2);
        // ... the order of the steps does not.
        assert_eq!((first.step_order(a1, b1), second.step_order(a2, b2)), (Less, Less));
        assert_eq!(
            (first.step_order(b1, a1), second.step_order(b2, a2)),
            (Greater, Greater)
        );
        // Ranks: the lists [banana] and [apple, banana] in both indexes become [1] and [0, 1].
        let (r1, n1) = first.ranked(&[&[b1], &[a1, b1]]);
        let (r2, n2) = second.ranked(&[&[b2], &[a2, b2]]);
        assert_eq!((&r1, &r2), (&vec![vec![1], vec![0, 1]], &vec![vec![1], vec![0, 1]]));
        assert_eq!((n1, n2), (vec![a1, b1], vec![a2, b2]));

        // The same step again takes no new number and no room.
        let kept = first.key_bytes;
        assert_eq!(first.number("skill", &apple, "other text").unwrap(), a1);
        assert_eq!((first.key_bytes, first.orders.len(), first.shows.len()), (kept, 2, 2));
        // A skill step and a recipe step with the same fields are two steps.
        assert_ne!(first.number("recipe", &apple, "").unwrap(), a1);

        // SECURITY: a zero byte inside a field can make two different steps join to the same bytes. They stay two
        // steps (the hash is over length-prefixed fields) in one fixed order, whichever was read first.
        let (left, right) = (["a\0b", "c"], ["a", "b\0c"]);
        let (mut x, mut y) = (Index::default(), Index::default());
        let (xl, xr) = (
            x.number("recipe", &left, "").unwrap(),
            x.number("recipe", &right, "").unwrap(),
        );
        let (yr, yl) = (
            y.number("recipe", &right, "").unwrap(),
            y.number("recipe", &left, "").unwrap(),
        );
        assert!(xl != xr && x.orders[xl as usize].key == x.orders[xr as usize].key);
        assert_eq!(x.step_order(xl, xr), y.step_order(yl, yr));
        assert_ne!(x.step_order(xl, xr), std::cmp::Ordering::Equal);
    }
}
