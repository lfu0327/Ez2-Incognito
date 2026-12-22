// v2.9.34 P3-16: pure-logic tests for wizard.html, run with `node tests/wizard-logic.test.mjs`.
// Pulls named top-level functions out of shim/wizard.html by brace matching, so the
// tests always run against the shipped code.
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const html = readFileSync(new URL('../shim/wizard.html', import.meta.url), 'utf8');
function fnSrc(name) {
  const start = html.indexOf(`function ${name}(`);
  if (start < 0) throw new Error(`missing function ${name}`);
  let i = html.indexOf('{', start), depth = 0;
  for (; i < html.length; i++) {
    if (html[i] === '{') depth++;
    else if (html[i] === '}' && --depth === 0) return html.slice(start, i + 1);
  }
  throw new Error(`unbalanced ${name}`);
}
const constSrc = (name) => {
  const m = html.match(new RegExp(`const ${name}=[^;]*;`));
  if (!m) throw new Error(`missing const ${name}`);
  return m[0];
};
const src = [constSrc('HL_AUTO'), ...['hlForGl', 'absRankOf', 'isDoneRec', 'computeLatestWithDelta', 'escJsQ'].map(fnSrc)].join('\n');
const api = new Function(`${src}; return {hlForGl, absRankOf, isDoneRec, computeLatestWithDelta, escJsQ};`)();

let n = 0;
const t = (name, fn) => { fn(); n++; };

t('hl auto/legacy/manual', () => {
  assert.equal(api.hlForGl('de', 'auto'), 'de');
  assert.equal(api.hlForGl('de', 'legacy'), 'en');
  assert.equal(api.hlForGl('tw', 'legacy'), 'zh-TW');
  assert.equal(api.hlForGl('us', 'auto'), 'en');
  assert.equal(api.hlForGl('au', 'manual', 'ja'), 'ja');
});
t('absRankOf prefers abs_rank', () => {
  assert.equal(api.absRankOf({ page: 2, rank: 3 }), 13);
  assert.equal(api.absRankOf({ page: 2, rank: 3, abs_rank: 11 }), 11);
  assert.equal(api.absRankOf({ page: 0, rank: 0 }), 0);
});
const base = { q: 'k', gl: 'tw', domain: 'example.com' };
t('latest ignores a later failed/blocked attempt', () => {
  const rows = [
    { ...base, recorded_at: '2026-12-01', status: 'ok', page: 1, rank: 5 },
    { ...base, recorded_at: '2026-12-10', status: 'ok', page: 1, rank: 3 },
    { ...base, recorded_at: '2026-12-20', status: 'error', captcha_status: 'blocked', page: 0, rank: 0, _rawIdx: 9 },
  ];
  const [cur] = api.computeLatestWithDelta(rows);
  assert.equal(cur.rank, 3);
  assert.equal(cur._delta, 2);
  assert.equal(cur._attempt.captcha_status, 'blocked');
  assert.equal(cur._attempt._rawIdx, 9);
});
t('only pending rows → row itself, no delta', () => {
  const [cur] = api.computeLatestWithDelta([{ ...base, recorded_at: '2026-12-20', status: 'pending', page: 0 }]);
  assert.equal(cur.status, 'pending');
  assert.equal(cur._attempt, undefined);
});
t('drop out of ranking', () => {
  const [cur] = api.computeLatestWithDelta([
    { ...base, recorded_at: '2026-12-01', status: 'ok', page: 1, rank: 5 },
    { ...base, recorded_at: '2026-12-02', status: 'ok', page: 0, rank: 0 },
  ]);
  assert.equal(cur._delta, -99);
});
t('escJsQ safe inside onclick="…"', () => {
  const out = api.escJsQ(`a'b"c<d>&\\e\nf`);
  assert.ok(!/["<>]/.test(out));
  assert.ok(!/\n/.test(out));
  assert.ok(out.includes("\\'"));
});
console.log(`wizard-logic: ${n} tests passed`);
