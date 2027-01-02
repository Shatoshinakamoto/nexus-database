/**
 * File: site/assets/lab/specs/nxdb-ed25519-sign.js
 * Purpose: Visual Lab spec for signed partition files. It follows crates/nxdb/src/sign.rs and the command
 *          `nxdb verify FILE --sig FILE --trust KEY`: the checks run in a fixed order and the first one that fails
 *          stops the rest. The main number is how many of the seven checks pass.
 * Inputs:  slider values (signer's clock against the reader's clock, length of the label, content bytes changed
 *          after signing) cleaned by ../studio-model.js, and the case (where the signer's key is listed).
 * Outputs: plain numbers and text for the two lab views. No page access, no network, no imports.
 * Security: pure arithmetic on bounded numbers (CWE-20 handled by the caller); text only (CWE-79). It explains the
 *          rules only: no key and no signature is made here.
 * Source of every constant: `MAX_LABEL` (128 characters), `SKEW_MS` (5 * 60 * 1000 ms = 5 minutes), `DOMAIN`
 *          ("nxdb-partition-sig-v1" and one zero byte = 22 bytes) and `message` (DOMAIN + root 32 + time 8 + label
 *          length 2 + label) in sign.rs. The order is that of `sign_partition` (label), then
 *          `verify_signature_with_revoked` (revoked key, trusted key, time, signature, root), then `verify_all` in
 *          `cmd_verify` (every chunk). `verify_with_trust` adds a rule for replaced keys, which this lab leaves out.
 *          The default label of 8 characters stands for "owner-pc", the example in
 *          docs/files/nxdb-partition-signature.md. A changed byte is taken to be in the content, not in the list of
 *          hashes at the start of the file.
 */

/** sign.rs `MAX_LABEL`. */
const MAX_LABEL = 128;
/** sign.rs `SKEW_MS`: 5 * 60 * 1000 ms, here in minutes. */
const SKEW_MIN = 5;
/** sign.rs `message`: domain text 22 + root 32 + signing time 8 + label length 2. */
const FIXED_MESSAGE_BYTES = 22 + 32 + 8 + 2;

const NOT_REACHED = 'Not reached. An earlier check failed, and the first failure ends the whole check.';

export default {
  id: 'nxdb-ed25519-sign',
  title: 'Signed partition files: the checks in order',
  summary: 'A hash shows that a file did not change, but not who made it. NXDB can add a signature: the maker signs the file\'s root hash with a private key, and readers check it with the public key. A reader accepts only keys it has listed. A key on the revoked list is refused even if it is also trusted.',
  status: 'opt-in',
  statusNote: 'Separate commands. nxdb sign FILE --key-dir DIR writes the signature. nxdb verify FILE --sig SIGFILE --trust KEY checks it. Without --sig, nxdb verify checks the bytes only and says that it did not check who made the file.',
  sources: [
    { path: 'crates/nxdb/src/sign.rs', symbols: ['sign_partition', 'valid_label', 'MAX_LABEL', 'SKEW_MS', 'message', 'verify_signature_with_revoked', 'load_or_create_key', 'owner_only'] },
    { path: 'crates/nxdb/src/bin/nxdb.rs', symbols: ['cmd_sign', 'cmd_verify'] },
    { path: 'crates/nxdb/src/partition.rs', symbols: ['verify_all'] },
  ],
  formula: 'accept = label ≤ 128 characters, key not revoked, key trusted, signing time ≤ reader\'s clock + 5 min, signature valid, signed root = file root, every chunk hash right. The first failure stops the check.',
  archetype: 'shield',
  nodes: ['Signer', 'Reader\'s key lists', 'Signed message', 'File content'],
  controls: [
    { id: 'ahead', label: 'Signer\'s clock ahead by', min: -10, max: 20, step: 1, value: 0, unit: 'min' },
    { id: 'label', label: 'Length of the label', min: 0, max: 160, step: 1, value: 8, unit: 'characters' },
    { id: 'changed', label: 'Bytes changed after signing', min: 0, max: 4, step: 1, value: 0, unit: 'bytes' },
  ],
  modes: [
    { id: 'trusted', label: 'Key on the trusted list' },
    { id: 'revoked', label: 'Key trusted and revoked' },
    { id: 'unlisted', label: 'Key on no list' },
  ],

  /**
   * @param {{ahead:number, label:number, changed:number}} p Clean slider values.
   * @param {string} mode 'trusted', 'revoked' or 'unlisted'.
   */
  model(p, mode) {
    // The seven checks in the order of the code. `true` means the check would pass on its own.
    const pass = [
      p.label <= MAX_LABEL, // sign_partition: valid_label
      mode !== 'revoked', // verify_signature_with_revoked: the revoked list comes first
      mode !== 'unlisted', // then the trusted list
      p.ahead <= SKEW_MIN, // then signed_at_ms > now_ms + SKEW_MS is refused
      true, // then the Ed25519 check: nothing in the signature file is edited in this lab
      true, // then the signed root against the file's root: changed content does not change the list of hashes
      p.changed === 0, // cmd_verify: verify_all reads every chunk
    ];
    // The first failure ends the check, so a later check counts only when every earlier one passed.
    const firstBad = pass.indexOf(false);
    const passed = firstBad < 0 ? pass.length : firstBad;
    const state = (i) => (i < passed ? 'ok' : 'bad');
    // Text of step i: its own good or bad text, or "not reached".
    const say = (i, good, wrong) => (i < passed ? good : (i === passed ? wrong : NOT_REACHED));
    const result = (i, goodWord, badWord) => ['Result', i < passed ? goodWord : (i === passed ? badWord : 'not reached'), i < passed ? 'good' : 'bad'];

    const when = p.ahead === 0 ? 'same time' : (p.ahead > 0 ? `${p.ahead} min in the future` : `${-p.ahead} min ago`);
    return {
      metric: { label: 'Checks passed', value: passed, unit: 'of 7' },
      steps: [
        {
          title: 'Sign the root of the file',
          text: say(0,
            'The signer first reads the whole file and checks it. Then it signs the root hash, the time and a short label. The private key file must belong to the signer, and on Linux and macOS no other account may read or change it.',
            `The label has ${p.label} characters. At most 128 are allowed, so nothing is signed and there is no signature to check.`),
          node: 0,
          state: state(0),
          kv: [['Label', `${p.label} characters`], ['Longest label', `${MAX_LABEL} characters`], ['Signed message', passed > 0 ? `${FIXED_MESSAGE_BYTES + p.label} bytes` : 'none'], result(0, 'signed', 'refused')],
        },
        {
          title: 'Is the key revoked?',
          text: say(1,
            'The reader looks at its list of revoked keys first. This key is not on it. A revoked key is one the reader no longer accepts, for example because it leaked.',
            'The key is on the reader\'s revoked list. It is refused at once, even though it is also on the trusted list. Revoked always wins.'),
          node: 1,
          state: state(1),
          kv: [['On the revoked list', mode === 'revoked' ? 'yes' : 'no'], result(1, 'not revoked', 'refused')],
        },
        {
          title: 'Is the key trusted?',
          text: say(2,
            'The key is on the reader\'s trusted list, so the check goes on.',
            'The key is not on the reader\'s trusted list. It is refused, even if the signature itself is correct. The reader accepts nobody by default.'),
          node: 1,
          state: state(2),
          kv: [['On the trusted list', mode === 'unlisted' ? 'no' : 'yes'], result(2, 'trusted', 'refused')],
        },
        {
          title: 'Is the signing time possible?',
          text: say(3,
            'Clocks differ a little, so a signing time up to 5 minutes in the future is accepted. There is no lower limit: old signatures stay valid.',
            `The signing time is ${p.ahead} minutes ahead of the reader's clock. More than 5 minutes is refused.`),
          node: 2,
          state: state(3),
          kv: [['Signed', when], ['Allowed ahead', `${SKEW_MIN} min`], result(3, 'accepted', 'refused')],
        },
        {
          title: 'Does the signature match?',
          text: say(4, 'The public key confirms the signature over the root, the time and the label. A change to any of them would break it.', ''),
          node: 2,
          state: state(4),
          kv: [['Method', 'Ed25519'], ['Signed message', passed > 0 ? `${FIXED_MESSAGE_BYTES + p.label} bytes` : 'none'], result(4, 'matches', 'refused')],
        },
        {
          title: 'Is it a signature for this file?',
          text: say(5, 'The reader works out the root again from the list of hashes in the file. It is the root that was signed, so the signature belongs to this file.', ''),
          node: 3,
          state: state(5),
          kv: [['Signed root and file root', passed > 5 ? 'the same' : 'not compared'], result(5, 'this file', 'refused')],
        },
        {
          title: 'Read every byte',
          text: say(6,
            'nxdb verify now reads the whole file and compares every chunk with its hash. All are right, and the room outside the segments is empty. The file is what the signer signed.',
            `${p.changed} byte${p.changed === 1 ? '' : 's'} of the content changed after signing. A chunk no longer matches its hash, so the file is refused.`),
          node: 3,
          state: state(6),
          kv: [['Bytes changed', String(p.changed)], result(6, 'accepted', 'refused')],
        },
      ],
    };
  },

  // Worked by hand from the order of the checks in sign.rs and cmd_verify.
  // 1. Clock equal, 8 characters, nothing changed, trusted key: all 7 checks pass.
  // 2. 5 minutes ahead is not more than 5 minutes, so it still passes: 7.
  // 3. 6 minutes ahead is more than 5. Label, revoked list and trusted list passed before it: 3.
  // 4. Key trusted and revoked: only the label check comes before the revoked list: 1.
  // 5. Key on no list: label and revoked list passed: 2.
  // 6. Trusted key, one content byte changed: the six checks before the full read pass: 6.
  // 7. Label of 129 characters: nothing is signed: 0.
  checks: [
    { params: { ahead: 0, label: 8, changed: 0 }, mode: 'trusted', metric: 7, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { ahead: 5, label: 128, changed: 0 }, mode: 'trusted', metric: 7, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok', 'ok'] },
    { params: { ahead: 6, label: 8, changed: 0 }, mode: 'trusted', metric: 3, states: ['ok', 'ok', 'ok', 'bad', 'bad', 'bad', 'bad'] },
    { params: { ahead: 0, label: 8, changed: 0 }, mode: 'revoked', metric: 1, states: ['ok', 'bad', 'bad', 'bad', 'bad', 'bad', 'bad'] },
    { params: { ahead: 0, label: 8, changed: 0 }, mode: 'unlisted', metric: 2, states: ['ok', 'ok', 'bad', 'bad', 'bad', 'bad', 'bad'] },
    { params: { ahead: 0, label: 8, changed: 1 }, mode: 'trusted', metric: 6, states: ['ok', 'ok', 'ok', 'ok', 'ok', 'ok', 'bad'] },
    { params: { ahead: 0, label: 129, changed: 0 }, mode: 'trusted', metric: 0, states: ['bad', 'bad', 'bad', 'bad', 'bad', 'bad', 'bad'] },
  ],
};
