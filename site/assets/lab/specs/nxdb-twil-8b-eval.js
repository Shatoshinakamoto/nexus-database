/**
 * File: site/assets/lab/specs/nxdb-twil-8b-eval.js
 * Purpose: Visual Lab spec for turning a language model file into database files. It follows
 *          crates/nxdb/src/model.rs: `schema_of` sorts each tensor into a file (one per block, one for the token
 *          table, one for the rest), `write_model` writes them plus the schema file, `RowTable::read` reads one
 *          token's row through 64 KiB chunks, and `verify_rebuild` proves that the source file can be rebuilt byte
 *          for byte. Sizes come from `ggml_block` in crates/nxdb/src/gguf.rs.
 * Scope:   the sliders start at the shape of TwIL-8B, the model this lab is named after. Every large tensor is
 *          given one number type here; the real Q4_K_M file mixes Q4_K and Q6_K. The header of the model file and
 *          the checksums and padding that each database file adds are not counted. No speed or test result is shown.
 * Inputs:  slider values (blocks, numbers per token, token to read) cleaned by ../studio-model.js.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant:
 *          gguf.rs `ggml_block`: Q4_K stores 256 numbers in 144 bytes (144 x 8 / 256 = 4.5 bits each), F16 one number in 2 bytes, F32 one in 4.
 *          model.rs `write_model`: chunks of 64 << 10 bytes for rows.nxdbp; it returns `by_part.len() + 1` files.
 *          `schema_of`: "layers/lNNNNN.nxdbp", "rows.nxdbp" (ROW_TABLES), "globals.nxdbp"; MODEL_FILE is the schema.
 *          docs/research/twil-8b.md, "Architecture" row: 40 layers, 4,096 numbers per token, 32 heads with 8 shared
 *          key/value heads (so key and value tensors are a quarter as wide), 12,800 in the inner layer, 100,352
 *          tokens. The 9 tensors per block and 3 outside are the ones a model of this kind has; the lab's default
 *          shape adds up to 8,791,592,960 numbers, the parameter count on the same page. Token 28 is an example.
 */

/** docs/research/twil-8b.md: inner layer width and number of tokens. */
const FFN = 12800;
const VOCAB = 100352;
/** 8 key/value heads for 32 heads: key and value tensors are a quarter of the width. */
const KV_SHARE = 8 / 32;
/** write_model: chunk size of rows.nxdbp, `64 << 10`. */
const ROW_CHUNK = 64 * 1024;
/** Tensors of one block: q, k, v, output, gate, up, down and two small norm tensors. */
const TENSORS_PER_BLOCK = 9;
/** Tensors outside the blocks: token table, output norm, output. */
const TENSORS_OUTSIDE = 3;

/** gguf.rs `ggml_block`: [numbers per block, bytes per block]. */
const Q4_K = [256, 144];
const F16 = [1, 2];
const F32 = [1, 4];
/** model.rs `tensor_bytes`: numbers ÷ numbers per block × bytes per block. */
const sizeOf = (numbers, [be, bb]) => (numbers / be) * bb;

const gb = (b) => `${(b / 1e9).toFixed(3)} GB`;
const mb = (b) => `${(b / 1e6).toFixed(1)} MB`;
const bytes = (b) => `${b.toLocaleString('en-US')} bytes`;

export default {
  id: 'nxdb-twil-8b-eval',
  title: 'Turning a language model file into database files',
  summary: 'NXDB can split a model file into one database file per block (one repeated layer of the model), one for the token table, one for the rest and one that describes them all. A program can then read just the piece it needs. The pieces must rebuild the original file byte for byte, or nothing is given out.',
  status: 'opt-in',
  statusNote: 'Separate commands: nxdb model import, nxdb model row, nxdb model verify and nxdb model export. The sliders start at the shape of TwIL-8B, a model of about 8.8 billion numbers.',
  sources: [
    { path: 'crates/nxdb/src/model.rs', symbols: ['import_gguf', 'schema_of', 'write_model', 'ROW_TABLES', 'RowTable', 'tensor_bytes', 'verify_rebuild', 'MODEL_FILE'] },
    { path: 'crates/nxdb/src/gguf.rs', symbols: ['ggml_block'] },
    { path: 'crates/nxdb/src/partition.rs', symbols: ['read_range'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['cmd_model'] },
    { path: 'docs/research/twil-8b.md', symbols: ['GraniteForCausalLM'] },
  ],
  formula: 'files = blocks + 3;  tensor size = numbers ÷ 256 × 144 bytes (Q4_K) or × 2 bytes (F16);  chunks read for a row = those from ⌊start ÷ 65,536⌋ to ⌊(end − 1) ÷ 65,536⌋, start = token × row size',
  archetype: 'pipeline',
  nodes: ['Model file (GGUF)', 'Block files', 'Token table', 'Rebuilt model file'],
  controls: [
    // docs/research/twil-8b.md: 40 layers.
    { id: 'blocks', label: 'Blocks in the model', min: 1, max: 80, step: 1, value: 40, unit: 'blocks' },
    // docs/research/twil-8b.md: hidden 4096. Steps of 256, because Q4_K packs 256 numbers at a time.
    { id: 'width', label: 'Numbers per token', min: 512, max: 8192, step: 256, value: 4096, unit: 'numbers' },
    // Input. 28 is the first token whose row crosses a chunk edge at the default width with Q4_K.
    { id: 'token', label: 'Token number to read', min: 0, max: 4000, step: 1, value: 28 },
  ],
  modes: [
    { id: 'q4k', label: 'Q4_K, 4.5 bits each' },
    { id: 'f16', label: 'F16, 16 bits each' },
    { id: 'damaged', label: 'Q4_K, one byte changed' },
  ],

  /**
   * @param {{blocks:number, width:number, token:number}} p Clean slider values.
   * @param {string} mode 'q4k', 'f16' or 'damaged' (Q4_K, one stored byte of the first block file was changed).
   */
  model(p, mode) {
    const type = mode === 'f16' ? F16 : Q4_K;
    const typeName = mode === 'f16' ? 'F16' : 'Q4_K';
    const damaged = mode === 'damaged';
    const w = p.width;
    const kv = w * KV_SHARE;
    // One block: q and output (w x w), k and v (w x kv), three inner tensors (w x FFN); two norms of w F32 numbers.
    const blockNumbers = 2 * w * w + 2 * w * kv + 3 * w * FFN;
    const blockBytes = sizeOf(blockNumbers, type) + sizeOf(2 * w, F32);
    // schema_of: `token_embd.weight` goes to rows.nxdbp, every tensor that is not `blk.N.*` to globals.nxdbp.
    const rowsBytes = sizeOf(w * VOCAB, type);
    const globalsBytes = sizeOf(w * VOCAB, type) + sizeOf(w, F32);
    const total = p.blocks * blockBytes + rowsBytes + globalsBytes;
    const numbers = p.blocks * (blockNumbers + 2 * w) + 2 * w * VOCAB + w;
    // write_model: by_part.len() + 1 = blocks + rows + globals, and the schema file.
    const files = p.blocks + 2 + 1;
    const tensors = p.blocks * TENSORS_PER_BLOCK + TENSORS_OUTSIDE;
    // row_table: row_bytes = table bytes / rows. RowTable::read: read_range(token * row_bytes, row_bytes).
    const rowBytes = rowsBytes / VOCAB;
    const start = p.token * rowBytes;
    // read_range: first = offset / chunk, last = (end - 1) / chunk; every chunk from first to last is checked.
    const first = Math.floor(start / ROW_CHUNK);
    const last = Math.floor((start + rowBytes - 1) / ROW_CHUNK);
    const chunks = last - first + 1;
    const checked = chunks * ROW_CHUNK;

    return {
      metric: { label: 'Model data to store', value: total / 1e9, unit: 'GB' },
      steps: [
        {
          title: 'Read the list of tensors',
          text: 'A model file (GGUF) starts with its settings and a list of its tensors, the tables of numbers the model learned. NXDB reads this start with fixed limits on every count and length. It copies the numbers and never runs them.',
          node: 0,
          state: 'ok',
          kv: [['Tensors', tensors], ['Numbers in all', numbers], ['Type of the large tensors', typeName]],
        },
        {
          title: 'Sort each tensor into a file',
          text: `Tensors named after a block go into that block's file. The token table gets its own file. The rest share one file. One more file describes everything, so there are ${p.blocks} + 3 files.`,
          node: 1,
          state: 'ok',
          kv: [['Files in the folder', files, 'hot'], ['Last block file', `layers/l${String(p.blocks - 1).padStart(5, '0')}.nxdbp`]],
        },
        {
          title: 'Work out the size of each file',
          text: mode === 'f16'
            ? 'F16 stores each number in 2 bytes. Small norm tensors use 4 bytes per number. The size follows from the shape and the type alone.'
            : 'Q4_K packs 256 numbers into 144 bytes. Small norm tensors use 4 bytes per number. The real TwIL-8B Q4_K_M file stores some tensors in a larger type (Q6_K), so it is bigger than this example.',
          node: 1,
          state: 'ok',
          kv: [['Data in all files', gb(total)]],
          table: {
            title: 'Data per file',
            head: ['File', 'Holds', 'Size'],
            rows: [
              { cells: ['layers/lNNNNN.nxdbp', 'one block', mb(blockBytes)] },
              { cells: ['rows.nxdbp', 'token table', mb(rowsBytes)] },
              { cells: ['globals.nxdbp', 'output tensors', mb(globalsBytes)] },
              { cells: ['model.nxdbp', 'the description', 'not counted here'], cls: 'dim' },
            ],
          },
        },
        {
          title: 'Read the row of one token',
          text: `Token ${p.token} has one row of ${w.toLocaleString('en-US')} numbers. The table is stored in chunks of 64 KiB, each with its own checksum. Only the ${chunks === 1 ? 'chunk that holds' : `${chunks} chunks that hold`} the row ${chunks === 1 ? 'is' : 'are'} read and checked.`,
          node: 2,
          state: 'ok',
          kv: [['Size of the row', bytes(rowBytes)], ['Chunks read', chunks], ['Size of the whole table', mb(rowsBytes)]],
          meter: {
            title: 'Bytes read for one row',
            total: checked,
            parts: [{ value: rowBytes, cls: 'accent' }, { value: checked - rowBytes, cls: 'dim' }],
            left: `Row: ${bytes(rowBytes)}`,
            right: `Read: ${bytes(checked)}`,
          },
        },
        {
          title: 'Rebuild the model file and compare',
          text: damaged
            ? 'One byte of a tensor in the first block file was changed. Its chunk no longer fits its checksum, so the rebuild stops and no file is given out. The token row above was still fine, because it is in another file.'
            : 'All pieces are joined in their old order. The result must have the same size and the same SHA-256 checksum as the source file. Then a program that uses it gets exactly the same numbers as from the original.',
          node: 3,
          state: damaged ? 'bad' : 'ok',
          kv: [['Rebuilt file', damaged ? 'Refused, nothing given out' : 'Same bytes as the source', damaged ? 'bad' : 'good']],
        },
      ],
    };
  },

  // Worked by hand from the shape and `ggml_block`.
  // One block at width 4096: 2 x 16,777,216 + 2 x 4,194,304 + 3 x 52,428,800 = 199,229,440 numbers.
  // Q4_K: / 256 x 144 = 112,066,560 bytes, plus norms 8,192 x 4 = 32,768: 112,099,328 bytes.
  // Token table 411,041,792 numbers = 231,211,008 bytes; output the same plus 16,384 for its norm.
  // 1) 40 x 112,099,328 + 231,211,008 + 231,227,392 = 4,946,411,520 bytes = 4.94641 GB.
  // 2) F16: 40 x (398,458,880 + 32,768) + 822,083,584 + 822,099,968 = 17,583,849,472 bytes = 17.58385 GB.
  // 3) One block, width 512: 20,316,160 numbers = 11,427,840 bytes + 4,096; tables 28,901,376 + 28,903,424:
  //    69,236,736 bytes = 0.0692367 GB.
  // 4) One changed byte: the size is the same as in 1), but the rebuild is refused.
  checks: [
    { params: { blocks: 40, width: 4096, token: 28 }, mode: 'q4k', metric: 4.94641, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { blocks: 40, width: 4096, token: 28 }, mode: 'f16', metric: 17.58385, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { blocks: 1, width: 512, token: 0 }, mode: 'q4k', metric: 0.0692367, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { blocks: 40, width: 4096, token: 28 }, mode: 'damaged', metric: 4.94641, states: ['ok', 'ok', 'ok', 'ok', 'bad'] },
  ],
};
