/**
 * File: site/assets/lab/specs/nxdb-merge-grow-train.js
 * Purpose: Visual Lab spec for building a model from other models without copying what stayed the same. It follows
 *          `merge_exact` (behind `merge_linear_with`) and `grow_depth` in crates/nxdb/src/lineage.rs (which parts
 *          are kept by reference and how many new bytes are planned) and `GrowthCaps::check` in crates/nxdb/src/growth_caps.rs (the two
 *          caps and the free disk floor, checked in that order before the first byte is written).
 * Scope:   one example model of the lab's own, described below. The numbers are planned bytes, worked out the way
 *          the code plans them. They are not measurements of a real model.
 * Inputs:  slider values (blocks changed or added, parameter cap, storage cap) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant:
 *          lineage.rs: planned new bytes of a merge = bytes of the parts that differ + metadata + 4096 x (tensors +
 *          16) + 2^20 (1 MiB); of a merge with `recipe_only` = the same without the parts that differ; of a
 *          depth grow = metadata + 4096 x (tensors + 16) + 2^20. KINSHIP_MIN = 0.8. `elem_size`: 2 bytes for an F16 number.
 *          growth_caps.rs: DEFAULT_MIN_FREE_DISK_BYTES = 10 x 2^30 (10 GiB); no parameter cap and no storage cap
 *          until one is given (GrowthCaps::default); the sliders show "not given" as 0. The command counts no earlier bytes against
 *          the storage cap (`existing_bytes: 0` in `cmd_lineage`).
 *          Example values that are not in the code: 32 blocks of 104,857,600 F16 numbers (200 MiB each), 200 MiB
 *          for the token table and output tensors together, 9 tensors per block and 3 outside the blocks, 2 MiB of
 *          metadata text, 14 GiB of free disk.
 */

const MIB = 1024 * 1024;
const GIB = 1024 * MIB;

/** Example model: see "Example values" in the header. */
const BLOCKS = 32;
const PARAMS_PER_BLOCK = 104857600;
const PARAMS_OUTSIDE = 104857600;
const BYTES_PER_PARAM = 2; // F16: `elem_size(T_F16)` is 2.
const TENSORS_PER_BLOCK = 9;
const TENSORS_OUTSIDE = 3;
const METADATA_BYTES = 2 * MIB;
/** Example drive: free space before the write. */
const FREE_BYTES = 14 * GIB;

/** growth_caps.rs DEFAULT_MIN_FREE_DISK_BYTES: 10 GiB stay free after the write. */
const FLOOR_BYTES = 10 * GIB;
/** lineage.rs: the fixed 1 MiB (`1 << 20`) in every planned size. */
const PLAN_BASE = MIB;
/** lineage.rs: 4096 bytes for each tensor record, and 16 records extra. */
const PER_TENSOR = 4096;
const EXTRA_RECORDS = 16;

const mib = (b) => `${(b / MIB).toFixed(1)} MiB`;
const gib = (b) => `${(b / GIB).toFixed(3)} GiB`;
const billion = (n) => `${(n / 1e9).toFixed(3)} billion`;

export default {
  id: 'nxdb-merge-grow-train',
  title: 'Building a model from others and writing only what is new',
  summary: 'NXDB can mix two or more related models, or stack more blocks (layers) onto one. Parts that stay the same are not copied. The new model names them by checksum and reads them from the old folder. Before the first byte is written, the plan is checked against a parameter cap, a storage cap and a free disk limit.',
  status: 'opt-in',
  statusNote: 'Separate commands: nxdb lineage merge and nxdb lineage grow. The caps --max-parameters and --max-storage-bytes are off until given. 10 GiB of free disk is kept unless --min-free-bytes says otherwise.',
  sources: [
    { path: 'crates/nxdb/src/lineage.rs', symbols: ['merge_exact', 'grow_depth', 'check_caps', 'SharedPart', 'KINSHIP_MIN', 'recipe_only', 'in_new_folder', 'elem_size'] },
    { path: 'crates/nxdb/src/growth_caps.rs', symbols: ['GrowthCaps', 'Planned', 'check', 'DEFAULT_MIN_FREE_DISK_BYTES', 'max_parameters', 'max_storage_bytes'] },
    { path: 'crates/nxdb/src/selftrain.rs', symbols: ['commit_generation'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['cmd_lineage', 'existing_bytes'] },
  ],
  formula: 'new bytes = parts that differ + metadata + 4096 × (tensors + 16) + 1 MiB;  refuse if parameters > parameter cap, or new bytes > storage cap, or free disk < new bytes + 10 GiB',
  archetype: 'journal',
  nodes: ['Source models', 'Parts kept by name', 'New bytes', 'Caps and disk limit', 'New model folder'],
  controls: [
    // Merge: blocks whose data differ between the two models. Grow: blocks stacked on top of the 32.
    { id: 'blocks', label: 'Blocks changed or added', min: 0, max: BLOCKS, step: 1, value: 8, unit: 'blocks' },
    // --max-parameters. GrowthCaps::default has none; in this lab 0 means that the flag is not given.
    { id: 'maxParams', label: 'Parameter cap (0 = none)', min: 0, max: 6, step: 0.25, value: 0, unit: 'billion' },
    // --max-storage-bytes. GrowthCaps::default has none; in this lab 0 means that the flag is not given.
    { id: 'maxStorage', label: 'Storage cap (0 = none)', min: 0, max: 6, step: 0.25, value: 0, unit: 'GiB' },
  ],
  modes: [
    { id: 'merge', label: 'Merge two models' },
    { id: 'recipe', label: 'Merge with --recipe-only' },
    { id: 'grow', label: 'Grow: add blocks' },
  ],

  /**
   * @param {{blocks:number, maxParams:number, maxStorage:number}} p Clean slider values.
   * @param {string} mode 'merge', 'recipe' or 'grow'.
   */
  model(p, mode) {
    const grow = mode === 'grow';
    // grow_depth: the new model has every listed block; a merge keeps the block count of its sources.
    const blocks = grow ? BLOCKS + p.blocks : BLOCKS;
    const tensors = blocks * TENSORS_PER_BLOCK + TENSORS_OUTSIDE;
    // parameters_of: every tensor of the new model counts, also those kept by reference.
    const params = blocks * PARAMS_PER_BLOCK + PARAMS_OUTSIDE;
    const fullBytes = params * BYTES_PER_PARAM;
    // Parts: one file per block, one for the token table, one for the tensors outside the blocks.
    const parts = blocks + 2;
    const differing = grow ? 0 : p.blocks;
    const kept = parts - differing;
    const blended = differing * PARAMS_PER_BLOCK * BYTES_PER_PARAM;
    const records = PER_TENSOR * (tensors + EXTRA_RECORDS);
    // merge_exact: metadata + records + 1 MiB, and the blended parts only when it is not a recipe.
    // grow_depth: metadata + records + 1 MiB, no tensor bytes at all.
    let newBytes = METADATA_BYTES + PLAN_BASE + records;
    if (mode === 'merge') newBytes += blended;

    // GrowthCaps::check, in its order. The first limit that is crossed ends the check.
    const paramCap = p.maxParams * 1e9;
    const storageCap = p.maxStorage * GIB;
    const overParams = p.maxParams > 0 && params > paramCap;
    const overStorage = !overParams && p.maxStorage > 0 && newBytes > storageCap;
    // free < new_bytes + min_free_disk_bytes
    const overDisk = !overParams && !overStorage && FREE_BYTES < newBytes + FLOOR_BYTES;
    const refused = overParams || overStorage || overDisk;
    const NOT_REACHED = 'Not reached. An earlier check already refused the plan.';

    const meter = {
      title: 'New bytes and a full copy',
      total: fullBytes / MIB,
      parts: [
        { value: newBytes / MIB, cls: refused ? 'over' : 'accent' },
        { value: Math.max(0, (fullBytes - newBytes) / MIB), cls: 'dim' },
      ],
      left: `New: ${mib(newBytes)}`,
      right: `Full copy: ${mib(fullBytes)}`,
    };

    return {
      metric: { label: 'New bytes planned', value: newBytes / MIB, unit: 'MiB' },
      steps: [
        {
          title: 'Open the source models',
          text: grow
            ? `The example model has ${BLOCKS} blocks. A block is one repeated layer of the model. ${p.blocks > 0 ? `The new model lists them all and then lists ${p.blocks} of them a second time, so it is deeper.` : 'No block is listed twice here, so the new model is as deep as the old one.'}`
            : 'This example mixes two models of the same shape, number by number. They must be related: a sample of their weights (learned numbers) must have a mean similarity of at least 0.8, where 1 is the same direction. If not, the merge is refused.',
          node: 0,
          state: 'ok',
          kv: [['Blocks in each source', BLOCKS], ['Blocks in the new model', blocks], ['Size of one block', mib(PARAMS_PER_BLOCK * BYTES_PER_PARAM)], ['Number type', 'F16, 2 bytes each']],
        },
        {
          title: 'Find the parts that can stay where they are',
          text: grow
            ? 'Every block of the new model is a block that already exists. All parts are named by the checksum of their file. No model data is copied.'
            : 'Each block is one file with a checksum. When both models have the same checksum for a part, the new model names it instead of copying it. This example keeps the token table and output tensors the same.',
          node: 1,
          state: 'ok',
          kv: [['Parts in the new model', parts], ['Kept by name', kept, 'good'], ['Parts that differ', differing, differing > 0 ? 'hot' : 'good']],
        },
        {
          title: 'Add up the new bytes',
          text: mode === 'recipe'
            ? 'Only the recipe is kept: the sources, the mix and the checksum of the result. To get that checksum the mix is worked out once, but the mixed parts are never written. The list of tensors and the metadata are written for a moment, so the plan counts them.'
            : (grow
              ? 'Only the list of tensors (tables of numbers), the metadata and the build record are new.'
              : 'Parts that differ are mixed and written in full. The list of tensors (tables of numbers), the metadata and the build record come on top. Only plain numbers (F32, F16, BF16) can be mixed. A packed tensor that differs is refused.'),
          node: 2,
          state: 'ok',
          kv: [
            ['Mixed parts to keep', mode === 'merge' ? mib(blended) : '0 MiB'],
            ['Lists and records', mib(newBytes - (mode === 'merge' ? blended : 0))],
          ],
          meter,
        },
        {
          title: 'Check the parameter cap',
          text: `Parameters are the numbers a model learned. The cap counts all of them, also the ones in parts that were not copied. ${p.maxParams > 0 ? 'The check fails if the count is above the cap.' : 'No cap is given here.'}`,
          node: 3,
          state: overParams ? 'bad' : 'ok',
          kv: [['Parameters', billion(params)], ['Cap', p.maxParams > 0 ? billion(paramCap) : 'none'], ['Result', overParams ? 'Refused' : 'Passes', overParams ? 'bad' : 'good']],
        },
        {
          title: 'Check the storage cap',
          text: overParams
            ? NOT_REACHED
            : `This command counts only the new bytes. ${p.maxStorage > 0 ? 'The check fails if they are above the cap.' : 'No cap is given here.'} The code that stores small trained add-ons runs the same three checks, but there the add-ons stored before count too.`,
          node: 3,
          state: overParams || overStorage ? 'bad' : 'ok',
          kv: overParams
            ? [['Result', 'Not checked', 'bad']]
            : [['New bytes', gib(newBytes)], ['Cap', p.maxStorage > 0 ? gib(storageCap) : 'none'], ['Result', overStorage ? 'Refused' : 'Passes', overStorage ? 'bad' : 'good']],
        },
        {
          title: 'Check the free disk space',
          text: overParams || overStorage
            ? NOT_REACHED
            : '10 GiB must stay free after the write. This check is on by default. The example drive has 14 GiB free, so at most 4 GiB may be written. If the free space cannot be read, the plan is refused.',
          node: 3,
          state: refused ? 'bad' : 'ok',
          kv: overParams || overStorage
            ? [['Result', 'Not checked', 'bad']]
            : [['Free on the example drive', gib(FREE_BYTES)], ['Needed', gib(newBytes + FLOOR_BYTES)], ['Result', overDisk ? 'Refused' : 'Passes', overDisk ? 'bad' : 'good']],
        },
        {
          title: 'Write the new model folder',
          text: refused
            ? 'Nothing is written and no folder is made, because the checks run first. The source models stay as they were.'
            : `The source models are only read. If anything fails on the way, the new folder is removed again. ${mode === 'recipe'
              ? 'Keep the sources: nxdb lineage materialize needs them to build the mixed parts from the recipe.'
              : 'Keep the sources: the new model still reads the parts it did not copy from them.'}`,
          node: 4,
          state: refused ? 'bad' : 'ok',
          kv: [['Decision', refused ? 'Refused, nothing written' : 'Written', refused ? 'bad' : 'good'], ['Full copy would write', mib(fullBytes)]],
        },
      ],
    };
  },

  // Worked by hand from lineage.rs and growth_caps.rs with the example model.
  // Merge: 32 x 9 + 3 = 291 tensors; records 4096 x (291 + 16) = 1,257,472 bytes = 1.1992 MiB; lists = 2 + 1 + 1.1992 = 4.1992 MiB.
  // 1) 8 blocks differ: 8 x 200 + 4.1992 = 1,604.1992 MiB. Free space needed 1.567 + 10 GiB, 14 GiB is there: written.
  // 2) 21 blocks differ: 4,204.1992 MiB is over the 4 GiB (4,096 MiB) that may be written: the disk check refuses.
  // 3) 8 blocks and a storage cap of 1.5 GiB = 1,536 MiB: 1,604.1992 is over, the storage check refuses.
  // 4) Recipe only, 21 blocks: only the lists, 4.1992 MiB, so the same merge now passes.
  // 5) Grow by 16: 48 blocks, 435 tensors; 4096 x 451 = 1,847,296 bytes = 1.7617 MiB; 2 + 1 + 1.7617 = 4.7617 MiB.
  //    Parameters 49 x 104,857,600 = 5,138,022,400, over a cap of 5 billion: refused although almost nothing is written.
  // 6) The same grow with a cap of 5.25 billion passes.
  checks: [
    { params: { blocks: 8, maxParams: 0, maxStorage: 0 }, mode: 'merge', metric: 1604.1992, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { blocks: 21, maxParams: 0, maxStorage: 0 }, mode: 'merge', metric: 4204.1992, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'bad', 'bad'] },
    { params: { blocks: 8, maxParams: 0, maxStorage: 1.5 }, mode: 'merge', metric: 1604.1992, states: ['ok', 'ok', 'ok', 'ok', 'bad', 'bad', 'bad'] },
    { params: { blocks: 21, maxParams: 0, maxStorage: 0 }, mode: 'recipe', metric: 4.1992, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { blocks: 16, maxParams: 5, maxStorage: 0 }, mode: 'grow', metric: 4.7617, states: ['ok', 'ok', 'ok', 'bad', 'bad', 'bad', 'bad'] },
    { params: { blocks: 16, maxParams: 5.25, maxStorage: 0 }, mode: 'grow', metric: 4.7617, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};
