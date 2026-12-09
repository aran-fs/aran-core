// Regression test for AranCore.normalizeInput / parseAranUrl tolerance of
// escaped and doubled aran:// links.  Run: node normalize.test.mjs
import { createRequire } from 'module';
const require = createRequire(import.meta.url);
require('../aes.js');
const C = require('../aran-core.js');

const WANT = 'https://cdn.ivjn.cn/2.mp4.Aran';
const CASES = [
  // exact broken src from a bug report (browser already decoded the query once)
  ['aran://aran%3A%2F%2Fcdn.ivjn.cn%2F2.mp4.Aran%3Fkey%3DYes%2CWe_Loving_U.', 'Yes,We_Loving_U.'],
  // fully URL-encoded link
  ['aran%3A%2F%2Fcdn.ivjn.cn%2F2.mp4.Aran%3Fkey%3DYes%2CWe_Loving_U.', 'Yes,We_Loving_U.'],
  // literal doubled scheme
  ['aran://aran://cdn.ivjn.cn/2.mp4.Aran?key=Yes,We_Loving_U.', 'Yes,We_Loving_U.'],
  // double-encoded
  ['aran%253A%252F%252Fcdn.ivjn.cn%252F2.mp4.Aran%253Fkey%253Dsecret', 'secret'],
  // clean (unchanged)
  ['aran://cdn.ivjn.cn/2.mp4.Aran?key=Yes,We_Loving_U.', 'Yes,We_Loving_U.'],
  // web+aran encoded
  ['web%2Baran%3A%2F%2Fcdn.ivjn.cn%2F2.mp4.Aran', 'Yes,We_Loving_U.'],
];

let fail = 0;
for (const [input, wantKey] of CASES) {
  let l;
  try {
    l = C.parseAranUrl(input);
  } catch (e) {
    fail++;
    console.log('FAIL (threw)', input.slice(0, 50), '::', e.message);
    continue;
  }
  const ok = l.manifestUrl === WANT && l.key === wantKey;
  if (!ok) fail++;
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${input.slice(0, 52)}`);
  if (!ok) console.log(`   manifestUrl=${l.manifestUrl} key=${JSON.stringify(l.key)}`);
}
console.log(fail === 0 ? '\nALL OK' : `\n${fail} FAILED`);
process.exit(fail === 0 ? 0 : 1);
