/**
 * Build with nothing installed.
 *
 * Node can strip TypeScript types on its own (module.stripTypeScriptTypes), so
 * the source stays typed TypeScript and the browser gets plain ES modules. No
 * bundler, no dependency tree, nothing to install.
 *
 *   node scripts/build.mjs     writes dist/ next to index.html
 */
import { mkdir, readFile, readdir, writeFile } from 'node:fs/promises';
import { stripTypeScriptTypes } from 'node:module';
import { dirname, join, relative } from 'node:path';

const root = new URL('..', import.meta.url).pathname;
const outDir = join(root, 'dist');

async function collect(dir) {
  const files = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) files.push(...(await collect(full)));
    else if (entry.name.endsWith('.ts')) files.push(full);
  }
  return files;
}

function rewriteImports(code) {
  return code.replace(/from '(\.\.?\/[^']+)'/g, (match, specifier) => {
    if (specifier.endsWith('.js') || specifier.endsWith('.ts')) return match;
    return `from '${specifier}.js'`;
  });
}

const files = [];
for (const entry of ['lib', 'ui']) {
  try {
    files.push(...(await collect(join(root, entry))));
  } catch {
    // a directory that does not exist yet is fine
  }
}

for (const file of files) {
  const source = await readFile(file, 'utf8');
  const js = rewriteImports(stripTypeScriptTypes(source, { mode: 'strip' }));
  const target = join(outDir, relative(root, file)).replace(/\.ts$/, '.js');
  await mkdir(dirname(target), { recursive: true });
  await writeFile(target, js, 'utf8');
}

console.log(`built ${files.length} modules into dist/`);
