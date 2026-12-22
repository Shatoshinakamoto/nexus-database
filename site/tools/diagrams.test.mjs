/**
 * File: site/tools/diagrams.test.mjs
 * Purpose: Tests that `<` and `>` in flowchart labels are kept when the site draws the Mermaid diagrams of the documents
 *          (a lost sign turns "TLS >= 1.2" into "TLS = 1.2"), and that a drawing which lost one is refused.
 * Run:     node --test site/tools/diagrams.test.mjs
 * Inputs:  short diagram texts in this file. No browser, no file and no network is used.
 * Security: the label text comes from documents; the tests confirm that it can only become text in the drawing, never
 *           new markup (CWE-79, NIST SP 800-53 SI-10).
 * Dependencies: Node.js built-in test runner and modules only.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { keepAngleSigns, lostAngleSigns } from './lib/mermaid.mjs';

test('the signs < and > of flowchart labels become entities, and nothing else changes', () => {
  const src = [
    '%% a comment with > stays',
    'flowchart LR',
    '  A["TLS >= 1.2<br/>next line"] -->|"a > b"| B{p -> q}',
    '  B -->|n > 2| C(ask <id> once) --> D["two',
    'lines <x>"]',
    '  C -->|"x"| E -->|y| F',
    '  classDef big fill:#fff',
  ].join('\n');
  assert.equal(keepAngleSigns(src), [
    '%% a comment with > stays',
    'flowchart LR',
    '  A["TLS #gt;= 1.2<br/>next line"] -->|"a #gt; b"| B{p -#gt; q}',
    '  B -->|n #gt; 2| C(ask #lt;id#gt; once) --> D["two',
    'lines #lt;x#gt;"]',
    '  C -->|"x"| E -->|y| F',
    '  classDef big fill:#fff',
  ].join('\n'));
  // Sequence diagrams already draw both signs, and their arrows contain them.
  const seq = 'sequenceDiagram\n  A->>B: size > 3, id <n>';
  assert.equal(keepAngleSigns(seq), seq);
});

test('markup in a label can only become text, never new markup', () => {
  const out = keepAngleSigns('flowchart LR\n  A["<script>alert(1)</script><img src=x>"]');
  assert.ok(!/<(?!br)/.test(out), out);
});

test('a drawing that lost a sign is refused', () => {
  const prepared = keepAngleSigns('flowchart LR\n  A["a >= 1"] --> B["x <id> y"]');
  assert.equal(lostAngleSigns(prepared, '<svg><style>a > b {}</style><text>a &gt;= 1</text><text>x &lt;id&gt; y</text></svg>'), null);
  assert.equal(lostAngleSigns(prepared, '<svg><text>a >= 1</text><text>x &lt;id> y</text></svg>'), null);
  assert.match(lostAngleSigns(prepared, '<svg><text>a = 1</text><text>x &lt;id&gt; y</text></svg>'), /1 ">" sign/);
  assert.match(lostAngleSigns(prepared, '<svg><text>a &gt;= 1</text><text>x y &gt;</text></svg>'), /1 "<" sign/);
});
