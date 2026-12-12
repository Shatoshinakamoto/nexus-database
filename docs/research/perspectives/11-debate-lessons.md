# 11. The LLM debate: what is worth keeping for NXDB

2026-12-12, second pass. The prompt includes a transcript of ChatGPT, Claude and Gemini debating who reaches
superintelligence first and what happens to human oversight. The owner asked for "what can be worth noting". The
first pass skipped it.

The debate is three chat models talking. It is not evidence about real systems, and the models changed position
within minutes when a person pushed back (the transcript says so itself). What is worth keeping are the **design
arguments** in it. Several of them translate directly into how a database for models should behave.

## 1. Arguments and what they mean for NXDB

| Argument in the debate | Design rule for NXDB | Where it is built or planned |
|---|---|---|
| "Once a system is building its own successes, a lab's approval step becomes a delay, not a control" | A self-improvement loop must never be able to approve its own changes. Learning writes go through a gate the model cannot pass | LRN-8: feedback is CLI-only (from a person). EMB-18: a model cannot set `approved_by_person` (fixed 2026-12-12) |
| "Ceremony stops being meaningful the moment humans can't refuse" | A human control must actually be able to change the outcome. A switch that the system can route around is not a control | Guard switches change behaviour immediately and are audited; locked guards cannot be switched by anyone, model included |
| "A veto that only holds until we decide it shouldn't is still a veto we control" | Controls that matter must be **outside** the system they control | Guards live outside the weights (Layer 7). The audit chain is verified by a separate command (`verify_audit`), not by the model |
| "Who decides what counts as burning?" | Emergency overrides need a definition written in advance and an expiry | Any override is a time-limited, audited switch, renewed only by a person |
| "The intervention should expire unless humans renew it" | Temporary permissions expire by default | Planned for guard switches: an optional `expires_at`, after which the switch returns to its default |
| "Two minds that can audit each other and publicly disagree" | Independent verification beats self-assessment | Focal path verifier (NXDB-7) is a different mechanism from the generator: tests, proofs, a second model. LiveCodeBench grading runs the code, it does not ask the model whether it passed |
| "Refusing to become the only infrastructure beneath it" | No single point of control or failure | Partitions can be held by many peers (network layer); signed packs let anyone verify without trusting the sender; open formats and an open licence |
| "Whoever controls the warehouses becomes the real government" | Whoever controls the data controls the model's answers | Provenance on every partition (own, verified, peer, unverified); peer data starts at low confidence; nothing imported is trusted by default |
| "If our no can always win, their authority is theater" | A person's correction must win over the model's belief | catdb teach/forget is exact: a person can remove a fact and it is gone, not "down-weighted" |
| The models changed position as soon as a person objected | Stated agreement is not evidence of alignment | Measure behaviour (refusal maps, [09](09-safety-guards.md) §3), never take a model's self-report |

## 2. What this means for "self-learning"

The owner asked elsewhere for a database that learns from failures (LRN rows, built). The debate's main worry, a
loop that stops waiting for approval, applies directly. NXDB keeps four properties for every learning path:

1. **Reversible.** Every learned item can be removed exactly (teach/forget, saga undo).
2. **Attributed.** Every item records where it came from and who confirmed it.
3. **Externally checked.** Promotion from "episodic" to "main" store needs a check the learner does not perform
   itself: a test, a person, or a verified source ([07](07-brain-and-nature.md) §1 consolidation).
4. **Bounded.** Size caps, wear budgets and expiry; nothing grows without limit.

## 3. New row

* **NXDB-9g, expiring switches**: guard switches and overrides can carry `expires_at`. When it passes, the switch
  returns to its default and the audit log records it. Locked guards are unaffected (they have no switch).
