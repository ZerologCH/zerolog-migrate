import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, extname } from 'node:path';

const SRC_DIR = new URL('../src', import.meta.url).pathname;
const ALLOWED_EXTS = new Set(['.ts', '.tsx', '.css']);

function walk(dir, out = []) {
  for (const entry of readdirSync(dir)) {
    if (entry === 'wasm-pkg') continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      walk(full, out);
    } else if (ALLOWED_EXTS.has(extname(full))) {
      out.push(full);
    }
  }
  return out;
}

const violations = [];
const files = walk(SRC_DIR);

for (const file of files) {
  const text = readFileSync(file, 'utf8');
  const lines = text.split('\n');
  lines.forEach((line, idx) => {
    const lineNo = idx + 1;
    if (line.includes('\u00df')) {
      violations.push(`${file}:${lineNo}: German eszett (ss required in de-CH)`);
    }
    if (line.includes('\u2014') || line.includes('\u2013')) {
      violations.push(`${file}:${lineNo}: Em/en dash forbidden`);
    }
    if (line.includes('dangerouslySetInnerHTML')) {
      violations.push(`${file}:${lineNo}: dangerouslySetInnerHTML forbidden`);
    }
    if (/https?:\/\/(fonts\.googleapis|fonts\.gstatic|cdn\.|unpkg\.com|cdnjs\.)/i.test(line)) {
      violations.push(`${file}:${lineNo}: Remote CDN/font URL forbidden`);
    }
  });
}

if (violations.length > 0) {
  console.error('Copy and security lint failed:');
  for (const v of violations) {
    console.error(`  - ${v}`);
  }
  process.exit(1);
}

console.log(`Copy and security lint passed across ${files.length} files.`);
