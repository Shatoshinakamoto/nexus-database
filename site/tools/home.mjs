/**
 * File: site/tools/home.mjs
 * Purpose: The text of the home page of the database site. It is a file of its own so that the numbers on it can be
 *          tested (home.test.mjs): every measured figure stands in MEASURED together with the repository document it
 *          comes from and the words that must be found there.
 * Inputs:  counts worked out by site/tools/build.mjs (labs, documents, plan rows, test functions) and the documents
 *          named in MEASURED.
 * Outputs: HTML text for site/index.html. Writes nothing, opens no network connection.
 * Security: only constants of this file and numbers are placed in the page; every text that comes from a file is escaped
 *           (CWE-79). A figure whose source no longer contains it stops the build (CWE-754, fail closed). The example
 *           commands use a placeholder for the access token, never a real one (CWE-798).
 * Dependencies: Node standard library, plus `esc` from ecosystem.mjs.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { esc } from './ecosystem.mjs';

/**
 * Measured figures of the home page: key -> [document, texts that must stand in it].
 * SECURITY: checkMeasured() refuses to build the page when a text is gone, so a corrected result cannot stay on the
 * home page in its old form.
 */
export const MEASURED = {
  catdb: ['docs/research/nxdb34-vs-catdb.md', ['240,942', '2,106 s (114 docs/s) | 20.0 s', '54.9 %', '**99.1 %**', '88.5 %', '2,000']],
  chat: ['docs/research/nxdb39-chat-hook.md', ['52 (42.3-61.5) | 57 (47.2-66.3) | **94 (87.5-97.2)**', 'off by default']],
  sliced: ['docs/research/nxdb5c-sliced-sketch.md', ['379.8', '4.9']],
  oneShot: ['docs/research/nxdb36-fast-open.md', ['0.046', '0.59']],
  gguf: ['docs/research/twil-8b.md', ['18.3 s', '10.8 s', '5,348,741,120 bytes', '364 segments']],
  drives: ['docs/roadmap/NXDB-ARCHITECTURE-PLAN.md', ['`997 us` p50', '`13,815.9 us` p95', 'measured read-only 2026-12-17']],
};

/** Stops the build when a measured text of the home page is no longer in its source document. */
export function checkMeasured(repoDir, measured = MEASURED) {
  for (const [key, [file, texts]] of Object.entries(measured)) {
    const doc = readFileSync(join(repoDir, file), 'utf8');
    for (const t of texts) if (!doc.includes(t)) throw new Error(`home page: "${t}" (${key}) is no longer in ${file}; correct the page and MEASURED`);
  }
}

/** Number of `#[test]` functions in the Rust sources. It says how many tests exist, not that they passed. */
export function countRustTests(repoDir) {
  let n = 0;
  // SECURITY: only regular files are read, links are not followed (CWE-59).
  for (const e of readdirSync(join(repoDir, 'crates'), { withFileTypes: true, recursive: true })) {
    if (e.isFile() && e.name.endsWith('.rs')) n += (readFileSync(join(e.parentPath, e.name), 'utf8').match(/^\s*#\[test\]/gm) || []).length;
  }
  return n;
}

/**
 * The home page.
 * @param {object} c
 * @param {number} c.labs number of Visual Labs
 * @param {number} c.docs number of repository documents on the site
 * @param {number} c.benchFiles number of recorded benchmark files under docs/research/data
 * @param {number} c.rustTests result of countRustTests
 * @param {object} c.plan result of countRows (roadmap.mjs)
 * @param {number} c.libraryOnly number of plan rows whose code has no caller yet
 * @param {string} c.commit short commit id, c.date its date
 * @param {string} c.eco the block with the other NEXUS sites (HTML, from ecoHome)
 * @param {(kind:string,title:string,html:string)=>string} c.callout
 * @param {(code:string,lang:string,title:string)=>string} c.codeBlock
 * @returns {string} HTML
 */
export function homeHtml(c) {
  const doc = (f) => `reference/${f}.html`;
  return `
<div class="hero">
  <h1>A database for knowledge, models and the memory of agents</h1>
  <p class="lead"><strong>NEXUS Database (<code>nxdb</code>)</strong> is one Rust program. It keeps documents, whole language models and an agent's memory in partition files, reads only the few files a question needs, and checks every block it reads against a hash.</p>
  <div class="hero-actions">
    <a href="tutorials/quickstart-store.html">Start the tutorial</a>
    <a href="learn/index.html">Learn how it works</a>
    <a href="lab/index.html">Open the Visual Lab</a>
    <a href="api/index.html">Commands and API</a>
  </div>
</div>

<div class="stats">
  <span class="stat"><b>99.1 %</b> of 2,000 look-up questions found the right document (54.9 % with catdb, our older database)</span>
  <span class="stat"><b>20 s</b> to build a store of 240,942 documents (2,106 s before)</span>
  <span class="stat"><b>94 of 100</b> chat answers right with a small model (52 without the store)</span>
  <span class="stat"><b>${Number(c.rustTests)}</b> Rust tests in the source</span>
  <span class="stat"><b>${Number(c.labs)}</b> interactive labs</span>
</div>

${c.callout('plain', 'What it is, in plain English', `<p>Think of a library with many small, sealed boxes instead of one huge book. A short index says which boxes can hold the answer. <code>nxdb</code> opens only those, checks the seal of each part it reads, and copies out the few sentences that fit into the space you allow, each with a note saying where it came from. The same kind of box can hold a whole language model, or the tasks, screens and skills that an agent wants to remember.</p>`)}

<h2>Choose your path</h2>
<div class="cards">
  <a class="card" href="tutorials/quickstart-store.html"><span class="card-kicker">New here</span><span class="card-title">Build a first store</span><span class="card-text">Turn a few documents into a store, ask it a question, teach it something new.</span></a>
  <a class="card" href="learn/index.html"><span class="card-kicker">Concepts</span><span class="card-title">Learn how it works</span><span class="card-text">Partitions, routing, choosing sentences, wear budgets, guards and agent memory.</span></a>
  <a class="card" href="lab/index.html"><span class="card-kicker">See it move</span><span class="card-title">Visual Lab (${Number(c.labs)})</span><span class="card-text">Change a slider and watch the rule work. The newer labs calculate with the formula of the real code.</span></a>
  <a class="card" href="api/index.html"><span class="card-kicker">Use it</span><span class="card-title">Commands, MCP and HTTP</span><span class="card-text">The <code>nxdb</code> command, the tool server for agents and the server for other programs.</span></a>
  <a class="card" href="benchmarks/index.html"><span class="card-kicker">Measured</span><span class="card-title">Benchmarks</span><span class="card-text">What was measured, on which machine, with ${Number(c.benchFiles)} recorded data files behind it.</span></a>
  <a class="card" href="reference/index.html"><span class="card-kicker">Details</span><span class="card-title">All ${Number(c.docs)} documents</span><span class="card-text">Features, file formats, commands and studies, as they stand in the repository.</span></a>
  <a class="card" href="roadmap/index.html"><span class="card-kicker">Status</span><span class="card-title">Roadmap</span><span class="card-text">${Number(c.plan.total)} rows of the plan: ${Number(c.plan.done)} marked built, ${Number(c.plan.open)} open, and the ones that missed their goal.</span></a>
  <a class="card" href="examples/index.html"><span class="card-kicker">Copy and run</span><span class="card-title">Examples</span><span class="card-text">Small programs and pages to start from.</span></a>
</div>

<h2>What it does, and what was measured</h2>
<table>
  <thead><tr><th>Part</th><th>What it does for you</th><th>Measured</th></tr></thead>
  <tbody>
    <tr><td><a href="learn/branch-router.html">Routing</a></td><td>Small bit tables say which files can hold a phrase. Only those files are read. The tables can stay on disk when memory is short.</td><td>240,942 texts from DBpedia: the asked-for document found for 99.1 % of 2,000 questions, the right topic for 88.5 %. With the tables on disk a look-up took 4.9 ms instead of 379.8 ms (<a href="${doc('research/nxdb34-vs-catdb')}">comparison</a>, <a href="${doc('research/nxdb5c-sliced-sketch')}">tables on disk</a>)</td></tr>
    <tr><td><a href="learn/focal-composer.html">Choosing the text</a></td><td>Picks the sentences that answer the question, up to a limit you set, and names the source of each one.</td><td>A 1.5B model answered 94 of 100 questions right with NXDB, 57 with catdb and 52 without any store (<a href="${doc('research/nxdb39-chat-hook')}">test</a>). One command from start to answer: 0.046 s (<a href="${doc('research/nxdb36-fast-open')}">timing</a>)</td></tr>
    <tr><td><a href="learn/model-schema.html">Models as files you can check</a></td><td>Takes in a GGUF model file, keeps every tensor under a hash and can write the same file again.</td><td>A 5.35 GB model with 363 tensors: taken in in 18.3 s, fully checked in 10.8 s (<a href="${doc('research/twil-8b')}">record</a>)</td></tr>
    <tr><td><a href="learn/storage-physics.html">Knowing the drive</a></td><td>Finds out what kind of drive a folder is on and avoids scattered reads where they are slow.</td><td>One Windows PC: a random read took 1.0 ms (middle value) on the NVMe drive, and up to 13.8 ms (95 % of reads) on the hard disk (<a href="${doc('roadmap/NXDB-ARCHITECTURE-PLAN')}">plan row NXDB-PC-6</a>)</td></tr>
    <tr><td><a href="learn/wear-budgets.html">Wear budgets</a></td><td>Counts what is written to each drive and can refuse a job that would pass the day's budget. You switch it on per command.</td><td>No measurement: this is a rule. See the <a href="lab/nxdb-wear-budget.html">wear lab</a></td></tr>
    <tr><td><a href="learn/safety-guards.html">Guards outside the model</a></td><td>Rules in a file that you can read and switch. Every change is written to a log first. The child safety guard cannot be switched off.</td><td>No measurement here. The studies of the detectors, with their errors, are in the <a href="${doc('research/nxdb9f-safeguard-detectors')}">safeguard report</a></td></tr>
    <tr><td><a href="learn/embodied-faculties.html">Memory for agents</a></td><td>Keeps screens, tasks, skills, waiting times and receipts of an agent in one folder with a hash chain, and offers them as tools.</td><td>Results per part are in the <a href="${doc('research/nxdb58-body-wave1')}">studies of the agent memory</a></td></tr>
  </tbody>
</table>

<h2>Try it from the command line, an agent or a program</h2>
<p>You need Rust. Build the command with <code>cargo build --release -p nxdb</code>. Every command below was run with the build of 2026-12-22.</p>
<div class="tabs" data-tabs>
${c.codeBlock(`# corpus.jsonl holds one document per line, for example:
# {"id":1,"l1":"rust","l2":"async","l3":"tokio","shard":"rust/async/tokio/s000","text":"Tokio runs async tasks on a pool of worker threads."}
nxdb store build corpus.jsonl my-store

# Ask a question. At most 256 tokens of text come back, with their sources.
nxdb compose my-store "How does Tokio share tasks between threads?" --budget 256 --render

# Teach it something new, then look at the log of changes.
echo "An SSD erases only whole blocks." | nxdb store teach my-store --leaf storage/ssd/pages --file - --source notes
nxdb store log my-store --last 3`, 'sh', 'Command line')}
${c.codeBlock(`# A tool server (MCP) for agents, over standard input and output. It can only read.
nxdb mcp --store notes=my-store

# Add --allow-store-write to let the agent teach and forget.
# Add --body my-agent (made with: nxdb body init my-agent) for tasks, skills and screens.`, 'sh', 'Agent tools (MCP)')}
${c.codeBlock(`# A server on this computer. Choose your own long random token.
export NXDB_SERVE_TOKEN="PUT-A-LONG-RANDOM-TOKEN-HERE"
nxdb serve my-store --addr 127.0.0.1:7440

# In another terminal, with the same token:
curl http://127.0.0.1:7440/v1/snapshot/query -H "Authorization: Bearer $NXDB_SERVE_TOKEN" \\
  -H "Content-Type: application/json" -d '{"q": "How does Tokio share tasks between threads?"}'`, 'sh', 'HTTP server')}
</div>

${c.callout('honest', 'What to know before you rely on it', `<ul>
  <li>Unless a row says otherwise, the numbers come from a cloud computer with 4 processor cores and the files already in memory. Your numbers will differ.</li>
  <li>In NEXUS Engine the use of a store in a chat is off until you switch it on.</li>
  <li>${Number(c.libraryOnly)} parts that the plan marks as built are library code with tests, and no command uses them yet. The <a href="roadmap/index.html">roadmap</a> names them.</li>
  <li>Splitting a model into files does not make it run faster than the drive can deliver it. <code>nxdb bound --model deepseek-v3 --machine low-end-laptop</code> prints at best about 0.26 tokens per second.</li>
  <li>The version is 0.1.0, and file formats can still change.</li>
</ul>
<p>Site built from commit <code>${esc(c.commit)}</code> (${esc(c.date)}).</p>`)}

<h2>The other NEXUS sites</h2>
<p>NEXUS Database is the storage, knowledge and memory layer. Each sister project has its own site and repository.</p>
${c.eco}
`;
}
