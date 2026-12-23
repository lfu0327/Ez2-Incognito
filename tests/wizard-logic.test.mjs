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
const src = [constSrc('HL_AUTO'), ...['hlForGl', 'absRankOf', 'isDoneRec', 'computeLatestWithDelta', 'escJsQ', 'stampManualEdit', 'csvCell', 'fileUrl'].map(fnSrc)].join('\n');
const api = new Function(`${src}; return {hlForGl, absRankOf, isDoneRec, computeLatestWithDelta, escJsQ, stampManualEdit, csvCell, fileUrl};`)();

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
t('manual rank edit drops stale abs_rank and marks the row', () => {
  const old = { q: 'k', gl: 'tw', page: 2, rank: 3, abs_rank: 11, sha256: 'x', top_competitors: [1], f: 'a' };
  const rec = api.stampManualEdit({ ...old, page: 1, rank: 4 }, old, false);
  assert.equal(rec.abs_rank, undefined);
  assert.equal(rec.top_competitors, undefined);
  assert.equal(rec.sha256, 'x'); // same video file → its hash still holds
  assert.equal(rec.manual, true);
  assert.ok(rec.edited_at);
  assert.equal(api.absRankOf(rec), 4);
});
t('note-only edit keeps measured fields; new file drops sha256', () => {
  const old = { q: 'k', gl: 'tw', page: 2, rank: 3, abs_rank: 11, sha256: 'x', f: 'a' };
  const same = api.stampManualEdit({ ...old, city: 'x' }, old, false);
  assert.equal(same.abs_rank, 11);
  assert.equal(same.manual, undefined);
  const nf = api.stampManualEdit({ ...old, f: 'b' }, old, false);
  assert.equal(nf.sha256, undefined);
  assert.equal(nf.manual, true);
  const added = api.stampManualEdit({ q: 'n', gl: 'us', page: 1, rank: 1 }, {}, true);
  assert.equal(added.manual, true);
});
t('csv cells never start a formula', () => {
  assert.equal(api.csvCell('=HYPERLINK("x")'), `"'=HYPERLINK(""x"")"`);
  assert.equal(api.csvCell('+1'), `"'+1"`);
  assert.equal(api.csvCell('@a'), `"'@a"`);
  assert.equal(api.csvCell('normal'), '"normal"');
  assert.equal(api.csvCell(-3), '"-3"'); // numbers stay numbers
});
t('file URLs encode each segment', () => {
  assert.equal(api.fileUrl('/Users/a/Desktop/hisstw #1', 'k?x.mp4'), 'file:///Users/a/Desktop/hisstw%20%231/k%3Fx.mp4');
  assert.equal(api.fileUrl('/Users/a/', '_archive/x.webp'), 'file:///Users/a/_archive/x.webp');
});
// v2.9.36 H3/M4/S1: rows are found by stable id; UI-only fields never reach disk.
const rowApi = new Function(`let gResRaw=[]; ${['rowSig', 'findRowIdx', 'stripUiFields', 'genRowId'].map(fnSrc).join('\n')}; return {set:(a)=>{gResRaw=a;}, rowSig, findRowIdx, stripUiFields, genRowId};`)();
t('edit finds the same row after a reload', () => {
  const a = { _uid: 'r1-a-0', q: 'x', gl: 'tw' }, b = { _uid: 'r1-a-1', q: 'y', gl: 'us' };
  rowApi.set([a, b]);
  const sig = rowApi.rowSig(b);
  rowApi.set([{ _uid: 'r0-z-0', q: 'new', gl: 'de' }, a, b]); // a batch added a row in front
  assert.equal(rowApi.findRowIdx('r1-a-1', sig), 2);
  // legacy rows (no id) are checked against their own fields
  rowApi.set([{ _uid: 'L0', q: 'old', gl: 'tw', recorded_at: '1' }]);
  const lsig = rowApi.rowSig({ q: 'old', gl: 'tw', recorded_at: '1' });
  assert.equal(rowApi.findRowIdx('L0', lsig), 0);
  rowApi.set([{ _uid: 'L0', q: 'other', gl: 'tw', recorded_at: '2' }]);
  assert.equal(rowApi.findRowIdx('L0', lsig), -1);
  assert.equal(rowApi.findRowIdx('r9-gone-0', ''), -1);
});
t('UI-only fields are stripped before saving', () => {
  const c = rowApi.stripUiFields({ q: 'k', _khLbl: 'x', _rawIdx: 3, _uid: 'L3', _attempt: {}, _anything: 1, id: 'r1' });
  assert.deepEqual(c, { q: 'k', id: 'r1' });
  assert.match(rowApi.genRowId(), /^u[a-z0-9]+-[a-z0-9]+$/);
});
t('re-run uses the original settings and puts Tab 3 back afterwards', () => {
  const el = {};
  for (const id of ['recSkipMode', 'recHlMode', 'recHlManual', 'recGl']) el[id] = { value: '' };
  el.recOrganic = { checked: false };
  Object.assign(el.recSkipMode, { value: 'today' });
  Object.assign(el.recHlMode, { value: 'auto' });
  Object.assign(el.recGl, { value: 'tw' });
  let city = 'auto';
  const env = {
    document: { getElementById: (id) => el[id] },
    getEffectiveRecCity: () => city,
    setEffectiveRecCity: (c) => { city = c; },
    populateRecCityOptions: () => {},
  };
  const code = `let gRerunRestore=null;${fnSrc('prefillRerunFrom')}${fnSrc('restoreAfterRerun')};return {prefillRerunFrom, restoreAfterRerun};`;
  const f = new Function(...Object.keys(env), code)(...Object.values(env));
  const notes = f.prefillRerunFrom([{ hl: 'de', gl: 'de', city: 'Berlin', rank_method: 'organic-v1' }]);
  assert.deepEqual(notes, []);
  assert.equal(el.recHlMode.value, 'manual');
  assert.equal(el.recHlManual.value, 'de');
  assert.equal(el.recGl.value, 'de');
  assert.equal(city, 'Berlin');
  assert.equal(el.recOrganic.checked, true);
  assert.equal(el.recSkipMode.value, 'none');
  f.restoreAfterRerun();
  assert.equal(el.recSkipMode.value, 'today');
  assert.equal(el.recHlMode.value, 'auto');
  assert.equal(el.recGl.value, 'tw');
  assert.equal(city, 'auto');
  assert.equal(el.recOrganic.checked, false);
  // old rows without hl → legacy language mode; mixed cities → country default
  const n2 = f.prefillRerunFrom([{ gl: 'uk', city: 'London' }, { gl: 'uk', city: 'Leeds' }]);
  assert.equal(el.recHlMode.value, 'legacy');
  assert.equal(el.recGl.value, 'gb');
  assert.equal(city, 'auto');
  assert.equal(n2.length, 1);
  f.restoreAfterRerun();
});

console.log(`wizard-logic: ${n} tests passed`);
