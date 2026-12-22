// v2.9.34 P1-8 / P3-16: tests the exact HOST_JS string shipped in src/lib.rs.
// Run: node tests/host-match.test.mjs
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const rs = readFileSync(join(root, 'src/lib.rs'), 'utf8');
const m = rs.match(/\/\/ HOST_JS_BEGIN\nconst HOST_JS: &str = r#"([\s\S]*?)"#;\n\/\/ HOST_JS_END/);
assert.ok(m, 'HOST_JS block not found');
const HOST_JS = m[1];

function make(dom) {
  // location.href is only used as a base URL for relative links.
  const location = { href: 'https://www.google.com/search?q=x' };
  return new Function('dom', 'location', HOST_JS + 'return {ez2Host,ez2Is,ez2Cite,ez2Self};')(dom, location);
}

const h = make('hisstw.com');
const cases = [
  ['https://nothisstw.com/', '', false],
  ['https://www.hisstw.com/en/', '', true],
  ['https://shop.hisstw.com/', '', true],
  ['https://hisstw.com', '', true],
  ['https://hisstw.com.evil.io/', '', false],
  ['https://www.google.com/url?q=https://www.hisstw.com/en/x&sa=U', '', true],
  ['https://www.google.com.tw/url?q=https://nothisstw.com/&sa=U', '', false],
  ['https://example.com/hisstw.com/page', '', false],
  // cite is only a fallback when the href is a Google link we cannot unwrap
  ['https://www.google.com/search?q=hisstw', 'https://www.hisstw.com › en', true],
  ['https://other.com/', 'https://www.hisstw.com › en', false],
  // a relative (Google-internal) link falls back to the cite text
  ['/relative', 'hisstw.com', true],
  ['/relative', 'nothisstw.com', false],
];
for (const [href, cite, want] of cases) {
  assert.equal(h.ez2Self(href, cite), want, `${href} | ${cite}`);
}
assert.equal(make('').ez2Self('https://anything.com/', ''), false, 'empty domain never matches');
console.log(`host-match: ${cases.length + 1} cases passed`);
