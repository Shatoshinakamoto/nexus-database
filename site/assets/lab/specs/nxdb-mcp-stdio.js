/**
 * File: site/assets/lab/specs/nxdb-mcp-stdio.js
 * Purpose: Visual Lab spec for the write rules of the MCP server (`nxdb mcp`). It follows `Server::tools`,
 *          `Server::call` and `Server::write` in crates/nxdb/src/mcp.rs: store write tools do not exist without
 *          --allow-store-write, each write takes one from a budget for the session, a full budget refuses, and a
 *          write that the store itself refuses is given back.
 * Inputs:  slider values (write calls sent, how many of them the store refuses, the write budget) cleaned by
 *          ../studio-model.js, and the case (write switch given or not).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `DEFAULT_MAX_WRITES` (1,000) and the four names in `WRITE_TOOLS` in mcp.rs;
 *          `Server::defs` lists 13 tools, so 9 are left without the write tools (a body folder, a code folder or a
 *          lessons store adds more tools, which have their own switch, --allow-write). The answer codes
 *          `unknown_tool` and `write_budget_spent` are the ones in `Server::call` and `Server::write`. The allowed
 *          range of --max-writes (1 to 100,000, `MAX_MAX_WRITES`) is checked in bin/nxdb.rs.
 *          The number of calls and of refused calls are examples. The lab lets the refused calls come first, while
 *          there is budget left. Coming later they would be answered `write_budget_spent`, and the number of
 *          accepted writes would be the same. An accepted write takes 1 from the budget even when it changes nothing
 *          (the same text taught twice), because `Server::write` gives the 1 back only on a refusal. A call whose
 *          arguments fail `validate` never reaches `Server::write` and is not part of the lab.
 */

/** Tools listed by `Server::defs`, and how many of them are in `WRITE_TOOLS`. */
const STORE_TOOLS = 13;
const WRITE_TOOLS = 4;

/** Writes a whole number with thousands separators, the same on every machine. */
const num = (v) => v.toLocaleString('en-US');

export default {
  id: 'nxdb-mcp-stdio',
  title: 'What a model may write through the MCP server',
  summary: 'nxdb mcp lets an AI model use NXDB stores as tools, over MCP (Model Context Protocol, a common way for programs to offer tools to a model). It cannot write to a store unless you switch that on. Then one session (one run of the server) may make a set number of store writes and no more.',
  status: 'opt-in',
  statusNote: 'The server runs only when nxdb mcp is started. Store write tools also need --allow-store-write. --max-writes N sets the budget: 1,000 by default, from 1 to 100,000.',
  sources: [
    { path: 'crates/nxdb/src/mcp.rs', symbols: ['WRITE_TOOLS', 'DEFAULT_MAX_WRITES', 'MAX_MAX_WRITES', 'with_store_writes', 'max_writes', 'defs', 'audit_write', 'audit_refusal'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['cmd_mcp', 'with_store_writes'] },
  ],
  formula: 'no write switch: every write call answers unknown_tool;  else a call takes 1 from the budget while writes < budget, and gives it back when the store refuses;  writes accepted = min(calls − refused, budget)',
  archetype: 'shield',
  nodes: ['Tool list', 'Write switch', 'Write budget', 'The store'],
  controls: [
    { id: 'calls', label: 'Write calls sent', min: 10, max: 3000, step: 10, value: 1200, unit: 'calls' },
    { id: 'refused', label: 'Refused by the store', min: 0, max: 500, step: 10, value: 100, unit: 'calls' },
    { id: 'budget', label: 'Write budget (--max-writes)', min: 10, max: 5000, step: 10, value: 1000, unit: 'writes' },
  ],
  modes: [
    { id: 'writes-on', label: 'With --allow-store-write' },
    { id: 'read-only', label: 'No write switch (default)' },
  ],

  /**
   * @param {{calls:number, refused:number, budget:number}} p Clean slider values.
   * @param {string} mode 'writes-on' or 'read-only'.
   */
  model(p, mode) {
    const on = mode === 'writes-on';
    // Calls the store itself refuses (a bad topic, an unknown document number). Never more than were sent.
    const refused = Math.min(p.refused, p.calls);
    const good = p.calls - refused;
    // Server::write: a good call takes 1 while `n < max_writes`; a refused one is taken and given back.
    const made = on ? Math.min(good, p.budget) : 0;
    const spent = on ? good - made : 0;
    const left = on ? p.budget - made : 0;

    const budgetState = !on || spent > 0 ? 'bad' : 'ok';
    const storeState = !on ? 'bad' : (refused > 0 ? 'warn' : 'ok');
    const endState = budgetState === 'bad' ? 'bad' : storeState;

    const meter = {
      title: on ? 'Writes and the budget' : 'Write calls',
      total: on ? Math.max(p.budget, good) : p.calls,
      parts: on ? [{ value: made, cls: 'ok' }, { value: spent, cls: 'over' }] : [{ value: p.calls, cls: 'over' }],
      marks: on ? [{ value: p.budget }] : [],
      left: `Accepted ${num(made)}`,
      // Without the write switch there is no budget: `cmd_mcp` refuses --max-writes on its own.
      right: on ? `Budget ${num(p.budget)}` : `Refused ${num(p.calls)}`,
    };

    return {
      metric: { label: 'Store writes accepted', value: made, unit: 'writes' },
      steps: [
        {
          title: 'Show the model its tools',
          text: on
            ? `With only stores set up, the server lists ${STORE_TOOLS} tools. ${WRITE_TOOLS} of them can write to a store: teach a document, forget one, remember a web page, import a Markdown text. The model can only name stores that you listed at the start.`
            : `With only stores set up, the server lists ${STORE_TOOLS - WRITE_TOOLS} tools, and none of them writes. The ${WRITE_TOOLS} tools that can write to a store are not even shown to the model.`,
          node: 0,
          state: 'ok',
          kv: [['Read-only tools', STORE_TOOLS - WRITE_TOOLS], ['Write tools', on ? WRITE_TOOLS : 0]],
        },
        {
          title: 'Check the write switch',
          text: on
            ? 'The server was started with --allow-store-write, so a write call goes on to the next checks.'
            : 'A write tool called by name still gets nowhere. The answer is unknown_tool, the same as for a tool that does not exist, and the call\'s details are not even read.',
          node: 1,
          state: on ? 'ok' : 'bad',
          kv: [['Write calls sent', num(p.calls)], ['Answer', on ? 'go on' : 'unknown_tool', on ? 'good' : 'bad']],
        },
        {
          title: 'Take one from the budget',
          text: !on
            ? 'No call gets this far. There is no budget without the write switch. If --max-writes is given without it, the server does not start.'
            : (spent > 0
              ? `Each write takes 1 from the budget of ${num(p.budget)}. After ${num(made)} writes it is empty, and ${num(spent)} good calls are refused with write_budget_spent.`
              : `Each write takes 1 from the budget of ${num(p.budget)}. ${num(left)} are left at the end.`),
          node: 2,
          state: budgetState,
          kv: [['Budget', on ? num(p.budget) : 'none'], ['Left at the end', on ? num(left) : 'none'], ['Refused: budget empty', num(spent), spent > 0 ? 'bad' : 'good']],
          meter,
        },
        {
          title: 'Let the store do the write',
          text: !on
            ? 'The store is not touched.'
            : (refused > 0
              ? `The store refuses ${num(refused)} calls, for example a topic name that is not allowed or a document that does not exist. Each refused call gives its 1 back to the budget.`
              : 'The store accepts every call that reaches it. A refused one would give its 1 back to the budget.'),
          node: 3,
          state: storeState,
          kv: [['Refused by the store', on ? num(refused) : 'none reached it'], ['Given back to the budget', on ? num(refused) : '0']],
        },
        {
          title: 'Count the writes',
          text: on
            ? 'Each accepted call counts as one write, even when it teaches a text the store already has. Every write and every refusal leaves a record for you on the error output, with the tool and the outcome, never the text that was written.'
            : 'Each refused call leaves one line for you on the error output, with the tool name and the answer. The store is exactly as it was.',
          node: 3,
          state: endState,
          kv: [['Writes accepted', num(made), made > 0 ? 'good' : 'bad'], ['Calls refused', num(p.calls - made)]],
          meter,
        },
      ],
    };
  },

  // Worked by hand from Server::call and Server::write.
  // 1,200 calls, 100 bad ones: 1,100 good. Budget 1,000: 1,000 writes accepted, 1,100 - 1,000 = 100 get
  //   write_budget_spent, and the 100 bad ones are given back.
  // 500 calls, none bad, budget 1,000: 500 writes, 500 left.
  // 500 calls, 50 bad, budget 1,000: 450 writes; the 50 bad ones cost nothing, so 550 are left.
  // 300 calls of which 500 would be bad: capped at 300, so no write is made and the budget stays full.
  // Without --allow-store-write: unknown_tool for all of them, 0 writes.
  checks: [
    { params: { calls: 1200, refused: 100, budget: 1000 }, mode: 'writes-on', metric: 1000, states: ['ok', 'ok', 'bad', 'warn', 'bad'] },
    { params: { calls: 500, refused: 0, budget: 1000 }, mode: 'writes-on', metric: 500, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { calls: 500, refused: 50, budget: 1000 }, mode: 'writes-on', metric: 450, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { calls: 300, refused: 500, budget: 1000 }, mode: 'writes-on', metric: 0, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { calls: 1200, refused: 100, budget: 1000 }, mode: 'read-only', metric: 0, states: ['ok', 'bad', 'bad', 'bad', 'bad'] },
  ],
};
