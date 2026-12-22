/**
 * File: site/assets/lab/specs/nxdb-focal-composer.js
 * Purpose: Visual Lab spec for the focal context composer. It follows the budget loop at the end of `compose`
 *          in crates/nxdb/src/compose.rs: ranked documents are added to the context one by one, each costs an
 *          estimated number of tokens, a document that does not fit is skipped, and the loop stops when the
 *          budget is nearly used or the chunk limit is reached.
 * Inputs:  slider values (token budget, document length, number of ranked documents) cleaned by
 *          ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79); the loop
 *          runs at most 128 times (CWE-400).
 * Source of every constant: `ComposeCfg::default` (budget_tokens 1024, max_chunks 32), `est_tokens`
 *          (characters / 4, rounded up, at least 1), `MIN_CHUNK_TOKENS` (16), `MAX_BUDGET_TOKENS` (32,768),
 *          the `take(cfg.max_chunks.saturating_mul(4))` in `compose` (only 4 x max_chunks ranked documents are
 *          tried), `ComposeCfg::validate` (budget 64..=32768, chunks 1..=256). The value 8 of the second case is
 *          this lab's example for the real flag --chunks.
 */

/** `MIN_CHUNK_TOKENS` in compose.rs: the loop stops when fewer tokens than this remain. */
const MIN_CHUNK_TOKENS = 16;
/** `ComposeCfg::default().max_chunks` in compose.rs. */
const DEFAULT_MAX_CHUNKS = 32;
/** Example value for --chunks in the second case. The flag accepts 1..=256 (`ComposeCfg::validate`). */
const EXAMPLE_MAX_CHUNKS = 8;

/** `est_tokens` in compose.rs: `s.chars().count().div_ceil(4).max(1)`. */
const estTokens = (chars) => Math.max(1, Math.ceil(chars / 4));

export default {
  id: 'nxdb-focal-composer',
  title: 'Fitting ranked documents into a token budget',
  summary: 'For each question NXDB builds a small context for the model. It ranks the documents it read, estimates how many tokens each one costs, and adds them best first until the token budget is used. A token is a word piece a model reads. Every piece of the context keeps its source, so it can be checked later.',
  status: 'on',
  statusNote: 'On by default in nxdb compose: a budget of 1,024 tokens and at most 32 chunks. Change them with --budget (64 to 32768) and --chunks (1 to 256).',
  sources: [
    { path: 'crates/nxdb/src/compose.rs', symbols: ['compose', 'ComposeCfg', 'est_tokens', 'MIN_CHUNK_TOKENS', 'MAX_BUDGET_TOKENS', 'budget_tokens', 'max_chunks', 'partition_root'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['budget_tokens', 'max_chunks'] },
  ],
  formula: 'tokens(doc) = characters ÷ 4, rounded up, at least 1;  add a doc if tokens ≤ tokens left;  stop when tokens left < 16 or chunks = max_chunks;  only the top 4 × max_chunks ranked docs are tried',
  archetype: 'pipeline',
  nodes: ['Ranked documents', 'Token estimate', 'Budget fill', 'Context with sources'],
  controls: [
    // Default 1024 is `ComposeCfg::default().budget_tokens`. The code allows 64..=32768; the slider stops at 4096.
    { id: 'budget', label: 'Token budget', min: 64, max: 4096, step: 64, value: 1024, unit: 'tokens' },
    // An input, not a setting: the length of each ranked document after compression. 800 is an example.
    { id: 'chars', label: 'Length of each document', min: 40, max: 8000, step: 40, value: 800, unit: 'characters' },
    // An input, not a setting: how many documents the partitions that were read hold. 40 is an example.
    { id: 'docs', label: 'Ranked documents', min: 1, max: 200, step: 1, value: 40 },
  ],
  modes: [
    { id: 'default', label: 'Default: 32 chunks' },
    { id: 'chunks-8', label: 'With --chunks 8' },
  ],

  /**
   * @param {{budget:number, chars:number, docs:number}} p Clean slider values.
   * @param {string} mode 'default' (max_chunks 32) or 'chunks-8' (max_chunks 8).
   */
  model(p, mode) {
    const maxChunks = mode === 'chunks-8' ? EXAMPLE_MAX_CHUNKS : DEFAULT_MAX_CHUNKS;
    // compose: `.take(cfg.max_chunks.saturating_mul(4))`: only the best 4 x max_chunks documents are tried.
    const tried = Math.min(p.docs, maxChunks * 4);
    const t = estTokens(p.chars);

    // The budget loop of compose, with every document the same length.
    let remaining = p.budget;
    let chunks = 0;
    let skipped = 0;
    let why = tried < p.docs ? `Top ${tried} documents were tried` : 'Every document was tried';
    for (let i = 0; i < tried; i += 1) {
      // compose: `if chunks.len() >= cfg.max_chunks || remaining < MIN_CHUNK_TOKENS { break; }`
      if (chunks >= maxChunks) { why = `${maxChunks} chunks reached`; break; }
      if (remaining < MIN_CHUNK_TOKENS) { why = `Fewer than ${MIN_CHUNK_TOKENS} tokens left`; break; }
      // compose: `if t > remaining { ... over += 1; continue; }` (a document that is not an exact match).
      if (t > remaining) { skipped += 1; continue; }
      remaining -= t;
      chunks += 1;
    }
    // compose: `tokens: cfg.budget_tokens - remaining`.
    const used = p.budget - remaining;
    const notReached = p.docs - chunks - skipped;
    const state = chunks === 0 ? 'bad' : (chunks < p.docs ? 'warn' : 'ok');

    const meter = {
      title: 'Budget used',
      total: p.budget,
      parts: [{ value: used, cls: state === 'ok' ? 'ok' : 'warn' }],
      marks: [{ value: p.budget - MIN_CHUNK_TOKENS }],
      left: `Used ${used} of ${p.budget} tokens`,
      right: `${chunks} chunk${chunks === 1 ? '' : 's'}`,
    };

    return {
      metric: { label: 'Tokens used', value: used, unit: 'tokens' },
      steps: [
        {
          title: 'Rank the documents',
          text: `Documents that hold the question as written come first. The rest follow by BM25, a score for how well their words match the question. Only the best 4 x ${maxChunks} = ${maxChunks * 4} ranked documents are tried.`,
          node: 0,
          state: 'ok',
          kv: [['Ranked documents', p.docs], ['Tried, at most', tried]],
        },
        {
          title: 'Estimate each document\'s tokens',
          text: `The composer does not run a tokenizer. It counts characters, divides by 4 and rounds up. So a document of ${p.chars} characters counts as ${t} tokens.`,
          node: 1,
          state: 'ok',
          kv: [['Characters', p.chars], ['Estimated tokens', t]],
        },
        {
          title: 'Fill the budget, best first',
          // Not modelled: a too long document that holds the question as written is cut by `trim`, not skipped.
          text: `A document is added when its tokens fit in what is left. One that does not fit is skipped and the next is tried. The loop ends when fewer than ${MIN_CHUNK_TOKENS} tokens are left or ${maxChunks} chunks are in. Not shown: a long document with the exact question in it is cut to fit.`,
          node: 2,
          state,
          kv: [['Budget', `${p.budget} tokens`], ['Chunks added', chunks], ['Skipped, do not fit', skipped], ['Not reached', notReached], ['Tokens left', remaining], ['Why the loop ended', why]],
          meter,
        },
        {
          title: 'Label every chunk with its source',
          text: chunks === 0
            ? 'No document fits, so the context is empty and there is nothing to label. A larger budget or shorter documents would change that.'
            : 'Each added document is one chunk of the context. A chunk carries its source, written as nxdb:shard#document, and the Merkle root of its partition, the file of documents it came from. That root is one hash for the whole file, so the bytes can be checked.',
          node: 3,
          state,
          kv: [['Chunks with a source', chunks], ['Tokens used', used], ['Left out', p.docs - chunks, p.docs - chunks > 0 ? 'warn' : 'good']],
          meter,
        },
      ],
    };
  },

  // Worked by hand from compose.rs (est_tokens, MIN_CHUNK_TOKENS = 16, default max_chunks = 32).
  // 1. Budget 1024, 800 characters, 40 documents, default: 800 / 4 = 200 tokens each. min(40, 128) = 40 are tried.
  //    Five fit: 5 x 200 = 1000, 24 tokens left. 24 is not under 16, so the loop goes on, and each of the other
  //    35 documents needs 200 > 24 and is skipped. Used 1000. Some documents are left out: warning.
  // 2. Same but only 4 documents: 4 x 200 = 800 used, all four are in: fine.
  // 3. Budget 128, 800 characters, 40 documents: 200 > 128, so every document is skipped. Used 0, empty context.
  // 4. Budget 1024, 200 characters (50 tokens), 40 documents, --chunks 8: min(40, 4 x 8) = 32 are tried, 8 are
  //    added (400 tokens), then the chunk limit of 8 stops the loop. Used 400.
  // 5. Budget 64, 40 characters (10 tokens), 40 documents, default: left goes 64, 54, 44, 34, 24, 14. After the
  //    fifth document 14 tokens are left, which is under 16, so the loop stops although 10 would still fit.
  //    Used 50.
  checks: [
    { params: { budget: 1024, chars: 800, docs: 40 }, mode: 'default', metric: 1000, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { budget: 1024, chars: 800, docs: 4 }, mode: 'default', metric: 800, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { budget: 128, chars: 800, docs: 40 }, mode: 'default', metric: 0, states: ['ok', 'ok', 'bad', 'bad'] },
    { params: { budget: 1024, chars: 200, docs: 40 }, mode: 'chunks-8', metric: 400, states: ['ok', 'ok', 'warn', 'warn'] },
    { params: { budget: 64, chars: 40, docs: 40 }, mode: 'default', metric: 50, states: ['ok', 'ok', 'warn', 'warn'] },
  ],
};
