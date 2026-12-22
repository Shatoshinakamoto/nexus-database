/**
 * File: site/assets/lab/specs/nxdb-write-probe.js
 * Purpose: Visual Lab spec for the bounded write probe. It follows `probe_writes` in
 *          crates/nxdb/src/write_probe.rs and the `probe-write` command in crates/nxdb/src/bin/nxdb.rs: the
 *          probe writes a new scratch file in whole 1 MiB blocks, then makes small appends that are each
 *          synced to disk, all inside fixed caps, and removes the file (the result field `removed` says
 *          whether that worked). The lab shows the most one probe may write and when the command refuses
 *          to start.
 * Inputs:  slider values (sequential MiB, number of appends, time limit) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports. The lab
 *          shows no speed or delay: those are measured by the real command, not worked out here.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `MAX_WRITE_PROBE_BYTES` (64 << 20 = 64 MiB), `MAX_APPENDS` (256),
 *          `MAX_WRITE_PROBE_TIME` (60 seconds), `APPEND_BYTES` (4096), `BLOCK` (1 << 20 = 1 MiB),
 *          `WriteProbeLimits::default` (16 MiB, 32 appends, 10 seconds), and the command's flag ranges, set
 *          by its `bounded` helper (--max-mib 1 to 64, default 16; --appends 0 to 256, default 32;
 *          --max-secs 1 to 60, default 10). The command works out `planned` = max bytes + appends x 4096.
 *          Each slider runs a little past its flag's range, so the refusal of an out-of-range value shows.
 */

const MIB = 1024 * 1024;
/** `APPEND_BYTES` in write_probe.rs: one append is 4,096 bytes. */
const APPEND_BYTES = 4096;
/** `MAX_WRITE_PROBE_BYTES` (64 MiB), `MAX_APPENDS` (256) and `MAX_WRITE_PROBE_TIME` (60 s). */
const MAX_MIB = 64;
const MAX_APPENDS = 256;
const MAX_SECS = 60;

const mib = (bytes) => `${(bytes / MIB).toFixed(3)} MiB`;

export default {
  id: 'nxdb-write-probe',
  title: 'Write probe with fixed caps and automatic cleanup',
  summary: 'A write probe times how fast a drive takes new data, and how long one small write takes to be safe on disk. Writing wears a drive, so NXDB never runs this probe by itself. It writes to a new scratch file, stays inside small fixed caps, and removes the file when it ends, after an error too.',
  status: 'opt-in',
  statusNote: 'A separate command: nxdb probe-write NEW_FILE. The flags --max-mib (1 to 64), --appends (0 to 256) and --max-secs (1 to 60) set the limits. This lab shows only how much the probe may write. It does not show speeds.',
  sources: [
    { path: 'crates/nxdb/src/write_probe.rs', symbols: ['probe_writes', 'WriteProbeLimits', 'MAX_WRITE_PROBE_BYTES', 'MAX_APPENDS', 'MAX_WRITE_PROBE_TIME', 'APPEND_BYTES', 'BLOCK', 'Scratch'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['bounded', 'planned', 'probe_writes', 'wear_begin'] },
  ],
  formula: 'planned bytes = max-mib × 1,048,576 + appends × 4,096;  refused if max-mib is outside 1 to 64, appends is outside 0 to 256, max-secs is outside 1 to 60, or anything already exists at the scratch path',
  archetype: 'tiers',
  nodes: ['Limits check', 'Scratch file', 'Timed writes', 'Cleanup and report'],
  controls: [
    { id: 'maxMib', label: 'Sequential bytes (--max-mib)', min: 1, max: 80, step: 1, value: 16, unit: 'MiB' },
    { id: 'appends', label: 'Synced appends (--appends)', min: 0, max: 300, step: 4, value: 32 },
    { id: 'secs', label: 'Time limit (--max-secs)', min: 1, max: 70, step: 1, value: 10, unit: 's' },
  ],
  modes: [
    { id: 'new-file', label: 'New scratch file' },
    { id: 'exists', label: 'Path already exists' },
  ],

  /**
   * @param {{maxMib:number, appends:number, secs:number}} p Clean slider values.
   * @param {string} mode 'new-file', or 'exists' where something is already at the scratch path.
   */
  model(p, mode) {
    // nxdb.rs `bounded`: a flag value outside its range is a usage error. Nothing is written.
    const mibOk = p.maxMib >= 1 && p.maxMib <= MAX_MIB;
    const appendsOk = p.appends >= 0 && p.appends <= MAX_APPENDS;
    const secsOk = p.secs >= 1 && p.secs <= MAX_SECS;
    const flagsOk = mibOk && appendsOk && secsOk;
    // probe_writes: create_new refuses an existing file, folder or link at the path.
    const exists = mode === 'exists';
    const runs = flagsOk && !exists;
    // probe_writes: blocks = (max_bytes / BLOCK).max(1); each block is 1 MiB. --max-mib gives whole MiB.
    const seqBytes = runs ? p.maxMib * MIB : 0;
    const appendBytes = runs ? p.appends * APPEND_BYTES : 0;
    // nxdb.rs: planned = lim.max_bytes + appends * APPEND_BYTES. bytes_total can be lower if time runs out.
    const planned = seqBytes + appendBytes;
    const capBytes = MAX_MIB * MIB + MAX_APPENDS * APPEND_BYTES;
    const flagState = flagsOk ? 'ok' : 'bad';
    const runState = runs ? 'ok' : 'bad';
    // probe_writes `pct`: with no appends there is nothing to time, and the three delay figures are 0.
    const appendState = !runs ? 'bad' : (p.appends === 0 ? 'warn' : 'ok');
    const range = (ok) => (ok ? 'good' : 'bad');

    let fileText = 'The scratch file is made with a create-new open, and on Unix only its owner may read or write it. If anything is already at the path, the open fails. So the probe can never overwrite another file or follow a link into one.';
    if (!flagsOk) fileText = 'A limit was out of range, so the command stopped with a usage error. No file is made.';
    else if (exists) fileText = 'Something is already at the path: a file, a folder or a link. The create-new open fails, so the probe is refused. What was there is left as it was.';

    let endText = 'A guard removes the scratch file on every way out, including errors, and the result says whether it is gone. It also reports the bytes really written. With --wear-ledger FILE, the planned bytes are charged first and then corrected to that count.';
    if (!runs) endText = 'Nothing was written, so there is nothing to delete and nothing to report. The probe did not wear the drive.';
    else if (p.appends === 0) endText = 'A guard removes the scratch file on every way out, including errors. With no appends, the three append delay figures in the result are 0. That 0 means not measured.';

    return {
      metric: { label: 'Most bytes one probe writes', value: planned / MIB, unit: 'MiB', limit: capBytes / MIB },
      steps: [
        {
          title: 'Check the three limits against their ranges',
          text: flagsOk
            ? 'The command accepts 1 to 64 MiB for the sequential pass, 0 to 256 appends and 1 to 60 seconds. All three values are in range. The ranges are small on purpose, because every probe wears the drive a little.'
            : 'The command accepts 1 to 64 MiB for the sequential pass, 0 to 256 appends and 1 to 60 seconds. A value here is out of range, so the command stops with a usage error before it writes anything.',
          node: 0,
          state: flagState,
          kv: [['--max-mib (1 to 64)', String(p.maxMib), range(mibOk)], ['--appends (0 to 256)', String(p.appends), range(appendsOk)], ['--max-secs (1 to 60)', String(p.secs), range(secsOk)]],
          meter: {
            title: 'Time limit against its cap',
            total: Math.max(MAX_SECS, p.secs),
            parts: [{ value: p.secs, cls: secsOk ? 'ok' : 'over' }],
            marks: [{ value: MAX_SECS }],
            left: `Asked ${p.secs} s`,
            right: 'Cap 60 s',
          },
        },
        {
          title: 'Make a new scratch file',
          text: fileText,
          node: 1,
          state: runState,
          kv: [['Scratch file', runs ? 'created' : 'not created', runs ? 'good' : 'bad']],
        },
        {
          title: 'Sequential pass, then one sync',
          text: runs
            ? `The probe writes ${p.maxMib} block${p.maxMib === 1 ? '' : 's'} of 1 MiB, filled with data that cannot be compressed. Then it asks the system once to put all of it safely on disk (a sync). It stops early if the time limit passes.`
            : 'Nothing is written, because the probe did not start.',
          node: 2,
          state: runState,
          kv: [['Blocks of 1 MiB', String(runs ? p.maxMib : 0)], ['Sequential bytes', mib(seqBytes)]],
        },
        {
          title: 'Small appends, each one synced',
          text: !runs
            ? 'Nothing is written, because the probe did not start.'
            : (p.appends === 0
              ? 'No appends were asked for, so this pass writes nothing and times nothing.'
              : `The probe adds 4,096 bytes to the end of the file ${p.appends} times, and syncs after each one. That is the cost of making one small record safe, as a database journal does. It stops early if the time limit passes.`),
          node: 2,
          state: appendState,
          kv: [['Appends', String(runs ? p.appends : 0)], ['Bytes per append', '4,096'], ['Appended bytes', mib(appendBytes)]],
        },
        {
          title: 'Delete the scratch file and report',
          text: endText,
          node: 3,
          state: appendState,
          kv: [['Planned bytes', mib(planned)], ['Most the caps allow', mib(capBytes)], ['Scratch file at the end', runs ? 'removed by the guard' : 'never made']],
          meter: {
            title: 'Planned bytes and the cap',
            total: capBytes,
            parts: [{ value: seqBytes, cls: 'ok' }, { value: appendBytes, cls: 'accent' }],
            marks: [{ value: capBytes }],
            left: `Planned ${mib(planned)}`,
            right: `Cap ${mib(capBytes)}`,
          },
        },
      ],
    };
  },

  // Worked by hand from probe_writes and the probe-write command. 1 MiB = 1,048,576 bytes.
  // 1. Defaults (16 MiB, 32 appends, 10 s): 16 MiB + 32 * 4,096 bytes = 16 MiB + 131,072 bytes
  //    = 16.125 MiB planned.
  // 2. The caps (64 MiB, 256 appends, 60 s): 64 MiB + 256 * 4,096 bytes = 64 MiB + 1 MiB = 65 MiB.
  // 3. --max-mib 65 is outside 1 to 64: usage error, 0 bytes written.
  // 4. Defaults, but something is already at the path: create-new fails, 0 bytes written.
  // 5. 16 MiB and 0 appends: 16 MiB planned. The append pass times nothing, so its figures are 0 (a warning).
  // 6. --max-secs 61 is outside 1 to 60: usage error, 0 bytes written.
  checks: [
    { params: { maxMib: 16, appends: 32, secs: 10 }, mode: 'new-file', metric: 16.125, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { maxMib: 64, appends: 256, secs: 60 }, mode: 'new-file', metric: 65, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { maxMib: 65, appends: 32, secs: 10 }, mode: 'new-file', metric: 0, states: ['bad', 'bad', 'bad', 'bad', 'bad'] },
    { params: { maxMib: 16, appends: 32, secs: 10 }, mode: 'exists', metric: 0, states: ['ok', 'bad', 'bad', 'bad', 'bad'] },
    { params: { maxMib: 16, appends: 0, secs: 10 }, mode: 'new-file', metric: 16, states: ['ok', 'ok', 'ok', 'warn', 'warn'] },
    { params: { maxMib: 16, appends: 32, secs: 61 }, mode: 'new-file', metric: 0, states: ['bad', 'bad', 'bad', 'bad', 'bad'] },
  ],
};
