/**
 * File: site/assets/lab/specs/nxdb-research-import.js
 * Purpose: Visual Lab spec for learning a document or a web page into a store. It follows `chunk_markdown` and
 *          `import_document_keyed` in crates/nxdb/src/store_import.rs, and `research_remember_at` and
 *          `lookup_with` in store_research.rs: size limits, how a long text is cut into parts, and when a
 *          remembered page counts as out of date.
 * Inputs:  slider values (size of the text, part size, days to keep a page) cleaned by ../studio-model.js. The lab
 *          reads no clock: the third case asks 7 days later.
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79).
 * Source of every constant: `DEFAULT_CHUNK_CHARS` (4,000), `MIN_CHUNK_CHARS` (500), `MAX_CHUNK_CHARS` (12,000),
 *          `MAX_DOC_CHUNKS` (1,024), `MAX_DOC_INPUT_BYTES` (32 MiB) and `MAX_DOC_MARKDOWN_BYTES` (16 MiB) in
 *          store_import.rs; `MAX_PAGE_BYTES` (256 KiB) and `MAX_TTL_DAYS` (3,650) in store_research.rs;
 *          `MAX_TEXT_BYTES` (64 KiB, up to which a page stays in one piece) in store_edit.rs. The default of 0 days
 *          is the default of --ttl-days in nxdb.rs and means "never out of date". The text size default is an
 *          example.
 * Cutting rule (`chunk_markdown`): lines are added to a part while the characters so far, plus the line, plus 1
 *          for the line end, are not over the part size.
 * Too many parts (`import_document_keyed`): the text is cut into at most 1,025 parts, one more than the store takes.
 *          Only when there are more than 1,024 is the report marked as truncated and the rest dropped.
 *          `whole_document` in nxdb.rs then ends `nxdb store import` with exit code 1, after the report.
 * Same file again (`import_unchanged`): the key of the record (`import_key`) holds the topic, the name, the part
 *          size, the kind of file, the converter and the hash of the file. The record belongs to one state of the
 *          main index (`router_root` in imports.nxdbp), so a compaction voids it. Then the file is converted again
 *          and the duplicate rule of `teach_many` finds every part. The record of a truncated import is used, too: it
 *          has the mark `cut` since 26 December 2026. A truncated record without that mark (made by an older nxdb) is
 *          not used once. The answer still says "truncated", and the command still ends with exit code 1.
 * Assumptions of this lab: every line has 63 plain characters and a line end (64 bytes), and there are no heading
 *          lines. (A heading starts a new part once the part is a quarter full.)
 */

const KIB = 1024;
/** One line of the example text: 63 characters and the line end. */
const LINE = 64;
/** `DEFAULT_CHUNK_CHARS`: the part size a remembered page always uses. */
const PAGE_PART = 4000;
/** `MAX_DOC_CHUNKS`: the most parts taken from one text. */
const MAX_PARTS = 1024;
/** `MAX_TEXT_BYTES`: a page up to this size is stored in one piece. */
const ONE_PIECE = 64 * KIB;
/** `MAX_PAGE_BYTES`: the longest page text that is taken. */
const MAX_PAGE = 256 * KIB;
/** Days between the first read and the question in the third case. An example, not a constant of the code. */
const LATER_DAYS = 7;

export default {
  id: 'nxdb-research-import',
  title: 'Learning a document or a web page in parts',
  summary: 'NXDB can take in a whole document, or the text of a web page you have read. Long texts are cut into parts at line ends, and each part keeps the file name or link it came from. For a web page the link is remembered too, so the next question about it needs no second download until the page is out of date.',
  status: 'opt-in',
  statusNote: 'Only on request: nxdb store import, nxdb store research-remember, or nxdb mcp --allow-store-write. nxdb does not download pages: you hand it the text. PDF and office files need the separate program nexus-docconv (NEXUS_DOCCONV_BIN).',
  sources: [
    { path: 'crates/nxdb/src/store_import.rs', symbols: ['chunk_markdown', 'import_document_keyed', 'import_unchanged', 'DEFAULT_CHUNK_CHARS', 'MIN_CHUNK_CHARS', 'MAX_CHUNK_CHARS', 'MAX_DOC_CHUNKS', 'MAX_DOC_MARKDOWN_BYTES'] },
    { path: 'crates/nxdb/src/store_research.rs', symbols: ['normalize_url', 'refuse_link_secret', 'research_remember_at', 'lookup_with', 'MAX_PAGE_BYTES', 'expires_at'] },
    { path: 'crates/nxdb/src/store_edit.rs', symbols: ['MAX_TEXT_BYTES', 'teach_many'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['whole_document', 'import_unchanged'] },
  ],
  formula: 'lines per part = floor(part size / 64);  parts = ceil(lines / lines per part), at most 1,024;  page <= 64 KiB: 1 part;  page > 256 KiB: refused;  out of date when days kept > 0 and days passed >= days kept',
  archetype: 'pipeline',
  nodes: ['File or link', 'Size check', 'Cut into parts', 'Store and ask again'],
  controls: [
    { id: 'size', label: 'Size of the text', min: 4, max: 512, step: 4, value: 100, unit: 'KiB' },
    { id: 'part', label: 'Part size for documents', min: 500, max: 12000, step: 500, value: 4000, unit: 'characters' },
    { id: 'keep', label: 'Keep a page for', min: 0, max: 30, step: 1, value: 0, unit: 'days' },
  ],
  modes: [
    { id: 'doc', label: 'Import a document' },
    { id: 'page', label: 'Remember a web page' },
    { id: 'again', label: 'Same page, 7 days later' },
  ],

  /**
   * @param {{size:number, part:number, keep:number}} p Clean slider values.
   * @param {string} mode 'doc', 'page' or 'again'.
   */
  model(p, mode) {
    const doc = mode === 'doc';
    const bytes = p.size * KIB;
    // Size limits: a page over MAX_PAGE_BYTES is refused. A document may have 16 MiB of text, far above the slider.
    const fits = doc || bytes <= MAX_PAGE;
    const whole = !doc && bytes <= ONE_PIECE;
    // chunk_markdown: a part takes lines while (characters so far + 63 + 1) is not over the part size.
    const partSize = doc ? p.part : PAGE_PART;
    const lines = bytes / LINE;
    const perPart = Math.floor(partSize / LINE);
    const wanted = whole ? 1 : Math.ceil(lines / perPart);
    const parts = fits ? Math.min(wanted, MAX_PARTS) : 0;
    // import_document_keyed: `truncated = parts.len() > MAX_DOC_CHUNKS`. A text that needs exactly 1,024 parts loses
    // nothing and is not marked.
    const truncated = fits && wanted > MAX_PARTS;
    // research_remember_at / lookup_with: 0 days = never out of date, else out of date from that day on.
    const stale = p.keep > 0 && LATER_DAYS >= p.keep;
    const n = (v) => v.toLocaleString('en-US');
    const partsText = `${n(parts)} ${parts === 1 ? 'part' : 'parts'}`;
    const keepText = p.keep === 0 ? 'no end date' : `${p.keep} ${p.keep === 1 ? 'day' : 'days'}`;
    const cutState = !fits ? 'bad' : (truncated ? 'warn' : 'ok');

    let cutText;
    if (!fits) cutText = 'Not reached.';
    else if (whole) cutText = 'A page of up to 64 KiB is not cut. It is stored as one text, exactly as you gave it.';
    else if (truncated) cutText = `A part takes ${perPart} lines of this example text. The whole text would need ${n(wanted)} parts. NXDB takes at most 1,024, drops the rest and marks the result as truncated. After its report, nxdb store import ends with exit code 1.`;
    else cutText = `Lines are added to a part until the next one would pass ${n(partSize)} characters. That is ${perPart} lines of this example text, so ${n(lines)} lines give ${partsText}. A line is cut only when it is longer than a whole part.`;

    let last;
    if (doc) {
      last = {
        title: 'Import the same file again',
        text: truncated
          ? 'The import is remembered, so nothing is converted or written again. The dropped rest stays missing, and the command ends with exit code 1 again. Use a larger part size, or import the rest as a second document.'
          : 'With the same file, name, topic, part size and converter, and all parts still there, nothing is converted or written again. After nxdb store compact the file is converted once more, but its parts are found and not stored twice.',
        state: truncated ? 'warn' : 'ok',
        kv: [['Converted again', 'no'], ['New parts', 0], ['Dropped rest', truncated ? 'still missing' : 'none', truncated ? 'warn' : 'good']],
      };
    } else if (!fits) {
      last = {
        title: mode === 'page' ? 'Remember the link' : 'Ask for the link 7 days later',
        text: 'The page was refused, so its link is not in the cache. A lookup says "missing".',
        state: 'bad',
        kv: [['Lookup', 'missing', 'bad']],
      };
    } else if (mode === 'page') {
      last = {
        title: 'Remember the link',
        text: p.keep === 0
          ? 'The link is cached with the ids of its parts. With 0 days, the default, it never goes out of date.'
          : `The link is cached with the ids of its parts. It counts as out of date ${p.keep} ${p.keep === 1 ? 'day' : 'days'} from now.`,
        state: 'ok',
        kv: [['Lookup now', 'fresh', 'good'], ['Kept for', keepText]],
      };
    } else {
      last = {
        title: 'Ask for the link 7 days later',
        text: stale
          ? 'The time you set is over, so the lookup says "stale": read the page again. The old parts stay in the store until the page is remembered again with other text.'
          : 'The lookup says "fresh" and gives the stored text back. The page does not have to be downloaded again.',
        state: stale ? 'warn' : 'ok',
        kv: [['Lookup', stale ? 'stale' : 'fresh', stale ? 'warn' : 'good'], ['Kept for', keepText], ['Days passed', LATER_DAYS]],
        meter: p.keep === 0 ? undefined : {
          title: 'Days passed and days kept',
          total: Math.max(p.keep, LATER_DAYS),
          parts: [{ value: LATER_DAYS, cls: stale ? 'warn' : 'ok' }],
          marks: [{ value: p.keep }],
          left: `${LATER_DAYS} days passed`,
          right: `Kept for ${keepText}`,
        },
      };
    }

    return {
      metric: doc
        ? { label: 'Parts cut from the text', value: parts, unit: 'parts', limit: MAX_PARTS }
        : { label: 'Parts cut from the text', value: parts, unit: 'parts' },
      steps: [
        {
          title: doc ? 'Get plain text from the file' : 'Clean up the link',
          text: doc
            ? 'Text and Markdown files are read as they are. PDF and office files are handed to a separate program, nexus-docconv, which gives Markdown back. nxdb never opens those formats itself.'
            : 'The part after "#" and click trackers such as utm_source are removed, and the host name is written in small letters. So two spellings of one link count as one page. A link with a password or secret key in it is refused.',
          node: 0,
          state: 'ok',
          kv: doc
            ? [['Largest PDF or office file', '32 MiB'], ['Read directly', '.md, .markdown, .txt']]
            : [['Link given', 'https://E.org/a?utm_source=x#top'], ['Link stored', 'https://e.org/a']],
        },
        {
          title: 'Check the size',
          text: doc
            ? `The plain text of a document may have up to 16 MiB. This one has ${p.size} KiB.`
            : `The text of a page may have up to 256 KiB. This one has ${p.size} KiB${fits ? '.' : ', so it is refused and nothing is stored.'}`,
          node: 1,
          state: fits ? 'ok' : 'bad',
          kv: [['Text', `${p.size} KiB`, fits ? 'good' : 'bad'], ['Limit', doc ? '16 MiB' : '256 KiB']],
        },
        {
          title: 'Cut long text into parts',
          text: cutText,
          node: 2,
          state: cutState,
          kv: [['Part size', whole ? 'not cut' : `${n(partSize)} characters`], ['Parts', parts, 'hot'], ['Most parts', n(MAX_PARTS)]],
          meter: {
            title: 'Parts against 1,024',
            total: Math.max(MAX_PARTS, fits ? wanted : 0),
            parts: [{ value: parts, cls: truncated ? 'warn' : 'ok' }, { value: fits ? wanted - parts : 0, cls: 'over' }],
            marks: [{ value: MAX_PARTS }],
            left: partsText,
            right: 'Limit 1,024 parts',
          },
        },
        {
          title: 'Store all parts as one edit',
          text: !fits
            ? 'Not reached.'
            : `Each part is stored with its source: ${doc ? 'the file name' : 'the link'}, and "#part-2", "#part-3" and so on for later parts. An answer can then say where it came from. A part whose text the topic already holds is not stored twice.`,
          node: 3,
          state: cutState,
          kv: [['Source of part 1', !fits ? 'none' : (doc ? 'guide.pdf' : 'https://e.org/a')], ['Source of part 2', parts < 2 ? 'none' : (doc ? 'guide.pdf#part-2' : 'https://e.org/a#part-2')]],
        },
        { ...last, node: 3 },
      ],
    };
  },

  // Worked by hand. A line is 64 bytes, so 1 KiB is 16 lines.
  // 1. Document, 100 KiB, parts of 4,000: 1,600 lines; floor(4,000 / 64) = 62 lines a part; 1,600 / 62 = 25.8: 26.
  // 2. The same with parts of 500: 7 lines a part; 1,600 / 7 = 228.6: 229 parts.
  // 3. Document, 512 KiB, parts of 500: 8,192 / 7 = 1,170.3: 1,171 wanted, 1,024 taken, the rest dropped.
  // 4. Page of 64 KiB: exactly the limit for one piece: 1 part.
  // 5. Page of 68 KiB: cut at 4,000 characters: 1,088 / 62 = 17.5: 18 parts. The document slider plays no role.
  // 6. Page of 260 KiB: over 256 KiB, refused: 0.
  // 7. 100 KiB page kept 7 days, asked after 7 days: 7 >= 7, out of date. Its 26 parts are still stored.
  // 8. The same kept 8 days: 7 < 8, still fresh.
  // 9. Document, 448 KiB, parts of 500: 7,168 / 7 = 1,024 exactly. That is not over 1,024: nothing is dropped, no mark.
  checks: [
    { params: { size: 100, part: 4000, keep: 0 }, mode: 'doc', metric: 26, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { size: 100, part: 500, keep: 0 }, mode: 'doc', metric: 229, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { size: 512, part: 500, keep: 0 }, mode: 'doc', metric: 1024, states: ['ok', 'ok', 'warn', 'warn', 'warn'] },
    { params: { size: 64, part: 4000, keep: 0 }, mode: 'page', metric: 1, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { size: 68, part: 500, keep: 0 }, mode: 'page', metric: 18, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { size: 260, part: 4000, keep: 0 }, mode: 'page', metric: 0, states: ['ok', 'bad', 'bad', 'bad', 'bad'] },
    { params: { size: 100, part: 4000, keep: 7 }, mode: 'again', metric: 26, states: ['ok', 'ok', 'ok', 'ok', 'warn'] },
    { params: { size: 100, part: 4000, keep: 8 }, mode: 'again', metric: 26, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { size: 448, part: 500, keep: 0 }, mode: 'doc', metric: 1024, states: ['ok', 'ok', 'ok', 'ok', 'ok'] },
  ],
};
