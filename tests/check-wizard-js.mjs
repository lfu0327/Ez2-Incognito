// v2.9.35: syntax-check every inline <script> in shim/wizard.html and the inline
// script of the exported client report template. Run: node tests/check-wizard-js.mjs
import { readFileSync, writeFileSync, mkdtempSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const html = readFileSync(new URL('../shim/wizard.html', import.meta.url), 'utf8');
const dir = mkdtempSync(join(tmpdir(), 'ez2js-'));
const blocks = [...html.matchAll(/<script>([\s\S]*?)\n<\/script>/g)].map(m => m[1]);
if (!blocks.length) throw new Error('no <script> block found');
blocks.forEach((b, i) => {
  const f = join(dir, `wizard-${i}.js`);
  writeFileSync(f, b);
  execFileSync(process.execPath, ['--check', f], { stdio: 'inherit' });
});
// export template: evaluate the template literal with empty data, then check its <script>
const line = html.split('\n').find(l => l.includes('return {rows, html:`'));
if (!line) throw new Error('export template not found');
const body = line.slice(line.indexOf('html:`') + 5, line.lastIndexOf('`') + 1);
const vars = [...new Set([...body.matchAll(/\$\{([A-Za-z_$][\w$]*)/g)].map(m => m[1]))];
const out = new Function(...vars, 'return ' + body)(...vars.map(v => (v === 'dataJson' ? '[]' : v === 'crJson' ? '{}' : '')));
const inner = [...out.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1]);
inner.forEach(s => new Function(s));
console.log(`check-wizard-js: ${blocks.length} wizard script block(s) + ${inner.length} export script(s) OK`);
