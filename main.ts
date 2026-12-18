// Fastest Log Secret Redactor — make.fun entry.
// Reads the only file in $MAKEFUN_INPUT_DIR (/input), writes the sanitized
// bytes to $MAKEFUN_OUTPUT_DIR (/output) with the same base name (.out).
//
// Exact order, per the brief:
//   1. API tokens  /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g        -> [KEY]
//   2. Emails      /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   3. Cards       /\b(?:\d{4}[- ]?){3}\d{4}\b/g            -> [CARD]
//
// The text is handled as latin1: every input byte maps to exactly one
// character and back, so non-ASCII UTF-8 bytes pass through untouched and
// the output is byte-for-byte the input with only the matches replaced.
// All pattern characters are ASCII, and \b/\d without the u flag are ASCII
// notions, so latin1 chars (codes 128-255) are non-word chars exactly as
// the corresponding UTF-8 characters are.
//
// Pass 2 is a hand scanner anchored on '@' (indexOf) instead of the regex:
// the email regex is by far the slowest of the three because it retries a
// greedy local-part scan at every word character. The scanner reproduces
// the regex's leftmost, greedy semantics exactly:
//   - a match using a given '@' must start at the beginning of the maximal
//     local-part run ending just before that '@' (a shorter local part
//     cannot change whether the domain matches, and the leftmost match
//     uses the longest local part);
//   - the domain is the maximal [A-Za-z0-9.-] run after '@'; the regex's
//     greedy [A-Za-z0-9.-]+ backtracks to the rightmost dot that has at
//     least one domain char before it and at least two letters after it,
//     then [A-Za-z]{2,} takes the whole following letter run;
//   - if that fails, no match uses this '@', and the next match must start
//     after it (a local part cannot contain '@');
//   - after a match, scanning resumes right after it, as with /g.
// Passes 1 and 3 keep native regex replace (faster than a JS scanner here);
// pass 1 uses the equivalent alternation [sp]k_...|mfk_... and pass 3 the
// unrolled card pattern, both verified equivalent by fuzzing.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

const LOCAL = new Uint8Array(256);
const DOM = new Uint8Array(256);
const LET = new Uint8Array(256);
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-')
  LOCAL[c.charCodeAt(0)] = 1;
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-')
  DOM[c.charCodeAt(0)] = 1;
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz')
  LET[c.charCodeAt(0)] = 1;

function redactEmails(s) {
  const n = s.length;
  const local = LOCAL;
  const dom = DOM;
  const let_ = LET;
  let out = null;
  let last = 0;
  let pos = 0;
  for (;;) {
    const at = s.indexOf('@', pos);
    if (at < 0) break;
    let l = at;
    while (l > pos && local[s.charCodeAt(l - 1)]) l--;
    if (l === at) {
      pos = at + 1;
      continue;
    }
    let d = at + 1;
    while (d < n && dom[s.charCodeAt(d)]) d++;
    let end = -1;
    for (let p = d - 1; p > at + 1; p--) {
      if (
        s.charCodeAt(p) === 46 && // '.'
        let_[s.charCodeAt(p + 1)] &&
        let_[s.charCodeAt(p + 2)]
      ) {
        let e = p + 3;
        while (e < d && let_[s.charCodeAt(e)]) e++;
        end = e;
        break;
      }
    }
    if (end < 0) {
      pos = at + 1;
      continue;
    }
    if (!out) out = [];
    out.push(s.slice(last, l), '[EMAIL]');
    last = end;
    pos = end;
  }
  if (!out) return s;
  out.push(s.slice(last));
  return out.join('');
}

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const file = readdirSync(inDir).find((x) => x.endsWith('.in'));
let s = readFileSync(inDir + '/' + file, 'latin1');
if (s.indexOf('_') >= 0)
  s = s.replace(/[sp]k_[A-Za-z0-9_-]{12,}|mfk_[A-Za-z0-9_-]{12,}/g, '[KEY]');
if (s.indexOf('@') >= 0) s = redactEmails(s);
s = s.replace(/\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g, '[CARD]');
writeFileSync(outDir + '/' + file.slice(0, -3) + '.out', s, 'latin1');
