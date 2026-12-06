// node extras/make-update-page.mjs: turns extras/update-page.html into src/cz_update_page.h.
// Run it after changing the page; the header is committed, so building needs no Node.js.
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const page = readFileSync(join(root, 'extras', 'update-page.html'), 'utf8').replace(/\r\n/g, '\n');
const manifest = JSON.stringify({ name: 'Firmware update', entry: '/.cz/ui.html', version: '1', theme: { background: '#0f172a', foreground: '#e2e8f0' } });

// One C string literal per line of the text.
const literal = (text) =>
  text
    .split(/(?<=\n)/)
    .map((line) => '    "' + line.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n') + '"')
    .join('\n');

writeFileSync(
  join(root, 'src', 'cz_update_page.h'),
  `/* Generated from extras/update-page.html by extras/make-update-page.mjs: change the page there. */
#ifndef CZ_UPDATE_PAGE_H
#define CZ_UPDATE_PAGE_H

static const char CZ_UPDATE_MANIFEST[] =
${literal(manifest)};

static const char CZ_UPDATE_PAGE[] =
${literal(page)};

#endif
`,
);
console.log(`src/cz_update_page.h: ${page.length} bytes of page`);
