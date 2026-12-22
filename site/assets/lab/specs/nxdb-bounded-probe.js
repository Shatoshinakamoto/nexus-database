/**
 * File: site/assets/lab/specs/nxdb-bounded-probe.js
 * Purpose: Visual Lab spec for the bounded read probe. It follows `probe_reads` in crates/nxdb/src/storage.rs:
 *          the probe reads one existing file front to back up to a byte cap, then small blocks at random
 *          places up to a count cap, and both passes check a time cap between reads (a read that is already
 *          under way is not cut off). The lab shows the most the caps let one probe read, and how
 *          `profile_from_probe` treats uncached and buffered results.
 * Inputs:  slider values (sequential byte cap, file size, random read count) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports. The lab
 *          shows no speed or delay: those are measured by the real command, not worked out here.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `ProbeLimits::default` (256 MiB sequential, 512 random reads, 4,096 bytes per
 *          random read, 10 seconds), `probe_reads` (a file under one 4,096-byte block is refused; the
 *          sequential cap is the smaller of the byte cap and the file size in whole 4,096-byte blocks; the
 *          sequential pass stops at half of the time cap; bytes read = sequential bytes + reads x block),
 *          `profile_from_probe` (seek-bound above 1,000 microseconds; buffered results can only add care), and
 *          the command's flag ranges in crates/nxdb/src/bin/nxdb.rs (--max-mb 1 to 16,384, --max-reads 1 to
 *          100,000, --max-secs 1 to 600). The 1,024 MiB start value of the file-size slider is an example.
 *          The code has no default for it: the operator names the file.
 */

const MIB = 1024 * 1024;
/** `ProbeLimits::default().random_read_bytes`: one random read is 4,096 bytes. The command has no flag for it. */
const BLOCK = 4096;
/** `ProbeLimits::default().max_time`: 10 seconds. The sequential pass may use half of it. */
const DEFAULT_SECS = 10;

const mib = (bytes) => `${(bytes / MIB).toFixed(3)} MiB`;

export default {
  id: 'nxdb-bounded-probe',
  title: 'Read probe with caps on bytes, reads and time',
  summary: 'To place data well, NXDB can time how fast a drive reads. The probe opens one existing file read-only. It reads up to a set number of bytes from the start, then a set number of small blocks at random places. It checks a time limit between reads, so a slow disk cannot keep it reading without end.',
  status: 'opt-in',
  statusNote: 'A separate command: nxdb probe FILE. The flags --max-mb, --max-reads and --max-secs change the caps. This lab shows only how much the caps let the probe read. It does not show speeds.',
  sources: [
    { path: 'crates/nxdb/src/storage.rs', symbols: ['probe_reads', 'ProbeLimits', 'ProbeResult', 'open_for_probe', 'profile_from_probe', 'FigureSource'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['probe_reads', 'ProbeLimits', 'profile_from_probe'] },
  ],
  formula: 'refused if the file is under 4,096 bytes;  sequential bytes ≤ min(byte cap, file size in whole 4,096-byte blocks);  random bytes ≤ reads × 4,096;  most bytes read = sequential bytes + random bytes',
  archetype: 'tiers',
  nodes: ['File to probe', 'Sequential pass', 'Random pass', 'Drive profile'],
  controls: [
    { id: 'maxMb', label: 'Sequential cap (--max-mb)', min: 16, max: 2048, step: 16, value: 256, unit: 'MiB' },
    { id: 'fileMb', label: 'Size of the probed file', min: 0, max: 4096, step: 64, value: 1024, unit: 'MiB' },
    { id: 'reads', label: 'Random reads (--max-reads)', min: 32, max: 2048, step: 32, value: 512 },
  ],
  modes: [
    { id: 'direct', label: 'Uncached reads (O_DIRECT)' },
    { id: 'buffered', label: 'Buffered reads' },
  ],

  /**
   * @param {{maxMb:number, fileMb:number, reads:number}} p Clean slider values.
   * @param {string} mode 'direct' (the file system accepted O_DIRECT on Linux) or 'buffered'.
   */
  model(p, mode) {
    const len = p.fileMb * MIB;
    // probe_reads: "file smaller than one probe block" is an error before anything is read.
    const refused = len < BLOCK;
    // probe_reads: seq_cap = max_seq_bytes.min(len - (len % 4096)). The command turns --max-mb into bytes.
    // The loop reads 1 MiB pieces while seq_bytes < seq_cap. The sliders give whole MiB, so it ends exactly on
    // seq_cap. For a file that is not a whole number of 4,096-byte blocks, the real loop can read on to the end
    // of the file, at most 4,095 bytes more.
    const seqCap = Math.min(p.maxMb * MIB, len - (len % BLOCK));
    const seqBytes = refused ? 0 : seqCap;
    // probe_reads: up to max_random_reads reads of one block each.
    const randomBytes = refused ? 0 : p.reads * BLOCK;
    // ProbeResult.bytes_read = seq_bytes + reads done x block. This is its largest possible value.
    const total = seqBytes + randomBytes;
    const fileSets = !refused && len - (len % BLOCK) < p.maxMb * MIB;
    const buffered = mode === 'buffered';
    // profile_from_probe: buffered numbers are an upper bound (FigureSource::MeasuredBuffered), shown as a warning.
    const endState = refused ? 'bad' : (buffered ? 'warn' : 'ok');
    const passState = refused ? 'bad' : 'ok';

    const meter = {
      title: 'Sequential pass and its cap',
      total: p.maxMb * MIB,
      parts: [{ value: seqBytes, cls: refused ? 'over' : 'ok' }],
      marks: [{ value: p.maxMb * MIB }],
      left: `May read ${mib(seqBytes)}`,
      right: `Cap ${p.maxMb} MiB`,
    };

    return {
      metric: { label: 'Most bytes one probe reads', value: total / MIB, unit: 'MiB' },
      steps: [
        {
          title: 'Open the file read-only',
          text: `The probe opens an existing file for reading only. It never writes or deletes. A file under one 4,096-byte block is refused. ${buffered ? 'Here the reads go through the system\'s file cache, because the file system refused uncached reads or the system is not Linux.' : 'On Linux it asks for uncached reads (O_DIRECT), so the system\'s file cache cannot make the drive look faster.'}`,
          node: 0,
          state: passState,
          kv: [['File size', `${p.fileMb} MiB`], ['Smallest file accepted', '4,096 bytes'], ['Probe', refused ? 'refused, file too small' : 'allowed', refused ? 'bad' : 'good']],
        },
        {
          title: 'Sequential pass, up to the byte cap',
          text: refused
            ? 'Nothing is read, because the file was refused.'
            : `The file is read from the start in 1 MiB pieces until the byte cap or the end of the file. ${fileSets ? 'Here the file is smaller than the cap, so the file sets the limit.' : 'Here the cap sets the limit.'} This pass also stops when half of the time cap has passed.`,
          node: 1,
          state: passState,
          kv: [['Byte cap', `${p.maxMb} MiB`], ['File, in whole blocks', `${p.fileMb} MiB`], ['This pass may read', mib(seqBytes)], ['Time for this pass', `${DEFAULT_SECS / 2} s of the default ${DEFAULT_SECS} s`]],
          meter,
        },
        {
          title: 'Random pass, up to the read count cap',
          text: refused
            ? 'Nothing is read, because the file was refused.'
            : `The probe then reads ${p.reads} blocks of 4,096 bytes at places spread over the file, and times each one. It stops early when the time cap has passed. The default time cap is 10 seconds for both passes together.`,
          node: 2,
          state: passState,
          kv: [['Random reads', String(p.reads)], ['Bytes per read', '4,096'], ['This pass may read', mib(randomBytes)]],
        },
        {
          title: 'Turn the result into a drive profile',
          text: refused
            ? 'The command ends with an error and no profile is made.'
            : (buffered
              ? 'Buffered results may come from the file cache, so they are an upper bound, not the drive\'s own speed. They can only add care: they can mark the drive as slow for random reads, but never clear that mark.'
              : 'Uncached results show the drive itself, so they replace the guess made from the drive class. If the middle random read takes more than 1,000 microseconds, the drive is marked as slow for random reads.'),
          node: 3,
          state: endState,
          kv: [['Most bytes read', mib(total)], ['Source recorded', refused ? 'none' : (buffered ? 'measured_buffered' : 'measured_direct'), endState === 'ok' ? 'good' : endState], ['Slow for random reads above', '1,000 µs middle read']],
        },
      ],
    };
  },

  // Worked by hand from probe_reads. 1 MiB = 1,048,576 bytes, one random read = 4,096 bytes.
  // 1. Cap 256 MiB, file 1,024 MiB, 512 reads: sequential = min(256, 1024) = 256 MiB;
  //    random = 512 * 4,096 = 2,097,152 bytes = 2 MiB; most bytes read = 258 MiB.
  // 2. Same caps, file of 64 MiB: sequential = min(256, 64) = 64 MiB; total = 64 + 2 = 66 MiB.
  // 3. Buffered reads with the default caps: the same 258 MiB, but the last step is a warning,
  //    because buffered results are an upper bound.
  // 4. An empty file (0 bytes is under 4,096): refused, nothing is read, 0 MiB.
  // 5. Cap 16 MiB, file 4,096 MiB, 32 reads: 16 MiB + 32 * 4,096 bytes (0.125 MiB) = 16.125 MiB.
  checks: [
    { params: { maxMb: 256, fileMb: 1024, reads: 512 }, mode: 'direct', metric: 258, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { maxMb: 256, fileMb: 64, reads: 512 }, mode: 'direct', metric: 66, states: ['ok', 'ok', 'ok', 'ok'] },
    { params: { maxMb: 256, fileMb: 1024, reads: 512 }, mode: 'buffered', metric: 258, states: ['ok', 'ok', 'ok', 'warn'] },
    { params: { maxMb: 256, fileMb: 0, reads: 512 }, mode: 'direct', metric: 0, states: ['bad', 'bad', 'bad', 'bad'] },
    { params: { maxMb: 16, fileMb: 4096, reads: 32 }, mode: 'direct', metric: 16.125, states: ['ok', 'ok', 'ok', 'ok'] },
  ],
};
