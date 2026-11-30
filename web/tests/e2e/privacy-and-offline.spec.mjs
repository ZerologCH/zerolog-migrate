import assert from 'node:assert/strict';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { homedir } from 'node:os';
import { extname, join, normalize, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = fileURLToPath(new URL('.', import.meta.url));
const WEB_DIR = resolve(__dirname, '../..');
const DIST_DIR = resolve(WEB_DIR, 'dist-offline');
const FIXTURES_DIR = resolve(WEB_DIR, '../tests/fixtures');

const STRICT_CSP =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; worker-src 'self' blob:; connect-src 'self'; base-uri 'self'; form-action 'none'; object-src 'none'; frame-ancestors 'none'";

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.wasm': 'application/wasm',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
};

function loadPlaywright() {
  const require = createRequire(import.meta.url);
  const candidates = [
    'playwright',
    resolve(WEB_DIR, '../../node_modules/playwright'),
  ];
  for (const id of candidates) {
    try {
      return require(id);
    } catch {
      // Try next resolution candidate.
    }
  }
  throw new Error(
    'Playwright konnte nicht geladen werden. Bitte pruefen Sie node_modules.',
  );
}

function buildBrowserEnv() {
  const home = homedir();
  const extraLibDirs = [
    join(home, '.local/chromium-libs/root/usr/lib/x86_64-linux-gnu'),
    join(home, '.local/pw-libs/root/usr/lib/x86_64-linux-gnu'),
    join(home, '.local/chromium-libs/root/lib/x86_64-linux-gnu'),
    join(home, '.local/pw-libs/root/lib/x86_64-linux-gnu'),
  ].filter((p) => existsSync(p));

  const env = { ...process.env };
  if (extraLibDirs.length > 0) {
    env.LD_LIBRARY_PATH = [
      ...extraLibDirs,
      ...(env.LD_LIBRARY_PATH ? [env.LD_LIBRARY_PATH] : []),
    ].join(':');
  }
  const fontsConf = join(home, '.local/chromium-libs/fonts.conf');
  if (!env.FONTCONFIG_FILE && existsSync(fontsConf)) {
    env.FONTCONFIG_FILE = fontsConf;
  }
  return env;
}

function assertStrictIndexHtml() {
  const indexPath = join(DIST_DIR, 'index.html');
  assert.ok(existsSync(indexPath), `dist-offline/index.html fehlt: ${indexPath}`);
  const html = readFileSync(indexPath, 'utf8');

  const inlineScriptRegex = /<script(?![^>]*\bsrc=)[^>]*>[\s\S]*?<\/script>/i;
  const inlineStyleRegex = /<style[^>]*>[\s\S]*?<\/style>/i;
  assert.equal(
    inlineScriptRegex.test(html),
    false,
    'dist-offline/index.html darf keine inline <script>-Bloecke enthalten (CSP)',
  );
  assert.equal(
    inlineStyleRegex.test(html),
    false,
    'dist-offline/index.html darf keine inline <style>-Tags enthalten (CSP)',
  );
}

function startStaticServer() {
  return new Promise((resolveServer, rejectServer) => {
    const server = createServer((req, res) => {
      const urlPath = (req.url ?? '/').split('?')[0];
      if (!urlPath.startsWith('/migrate')) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Not found');
        return;
      }

      let relPath = urlPath.slice('/migrate'.length);
      if (relPath === '' || relPath === '/') {
        relPath = '/index.html';
      }

      const safePath = normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, '');
      let filePath = join(DIST_DIR, safePath);
      if (!existsSync(filePath) || statSync(filePath).isDirectory()) {
        filePath = join(DIST_DIR, 'index.html');
      }

      const ext = extname(filePath).toLowerCase();
      const mime = MIME_TYPES[ext] ?? 'application/octet-stream';
      const body = readFileSync(filePath);

      res.writeHead(200, {
        'Content-Type': mime,
        'Content-Security-Policy': STRICT_CSP,
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        'Cache-Control': 'no-store',
      });
      res.end(body);
    });

    server.on('error', rejectServer);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        rejectServer(new Error('Server-Port konnte nicht ermittelt werden'));
        return;
      }
      resolveServer({ server, port: addr.port });
    });
  });
}

async function run() {
  assertStrictIndexHtml();
  const { chromium } = loadPlaywright();
  const { server, port } = await startStaticServer();
  const baseUrl = `http://127.0.0.1:${port}/migrate/`;

  let browser;
  try {
    browser = await chromium.launch({
      headless: true,
      env: buildBrowserEnv(),
    });
    const context = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      acceptDownloads: true,
    });
    const page = await context.newPage();

    const pageErrors = [];
    const consoleErrors = [];
    const cspViolations = [];

    await page.addInitScript(() => {
      window.__cspViolations = [];
      window.addEventListener('securitypolicyviolation', (ev) => {
        window.__cspViolations.push({
          violatedDirective: ev.violatedDirective,
          blockedURI: ev.blockedURI,
        });
      });
    });

    page.on('pageerror', (err) => pageErrors.push(err.message));
    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        consoleErrors.push(msg.text());
      }
    });

    await page.goto(baseUrl, { waitUntil: 'networkidle' });
    await page.waitForSelector('[data-wasm-ready="true"]', { timeout: 15_000 });
    await page.waitForSelector('[data-testid="core-version-badge"]', { timeout: 10_000 });

    // Record every outgoing request AFTER initial static assets and WASM worker are ready.
    const postInitRequests = [];
    page.on('request', (req) => {
      postInitRequests.push(`${req.method()} ${req.url()}`);
    });

    // 1. Sample inventory -> diagnostics & capacity -> auto-map -> export Plan JSON
    await page.click('[data-testid="load-sample-btn"]');
    await page.waitForSelector('[data-testid="planner-status"]');

    await page.click('#tab-inventory');
    await page.waitForSelector('[data-testid="virtualized-vm-grid"]');
    await page.waitForSelector('[data-testid="diagnostic-list"]');
    await page.waitForSelector('[data-testid="capacity-summary"]');

    await page.click('#tab-network');
    await page.click('[data-testid="auto-map-network-btn"]');
    await page.waitForSelector('[data-testid="planner-status"]');

    await page.click('#tab-review');
    await page.waitForSelector('[data-testid="config-diff-viewer"]');

    const [download] = await Promise.all([
      page.waitForEvent('download'),
      page.click('[data-testid="export-plan-json-btn"]'),
    ]);
    assert.ok(download.suggestedFilename().endsWith('.json'), 'Plan-Export sollte .json sein');

    // 1b. Cluster-Planung mit echtem WASM-Kern: Beispiel-Cluster, Platzierung, HA, Cutover, Exporte
    await page.click('#tab-import');
    await page.click('[data-testid="load-sample-cluster-import-btn"]');
    await page.locator('[data-testid="planner-status"]', { hasText: /Beispiel-Cluster/ }).waitFor();
    await page.click('#tab-cluster');
    await page.waitForSelector('[data-testid="cluster-node-table"]');
    await page.click('[data-testid="apply-placement-btn"]');
    await page.waitForSelector('[data-testid="placement-result"]');
    await page.waitForSelector('[data-testid="nplus-status"]');
    const [reportDownload] = await Promise.all([
      page.waitForEvent('download'),
      page.click('[data-testid="export-placement-report-btn"]'),
    ]);
    assert.ok(reportDownload.suggestedFilename().endsWith('.placement.json'));
    await page.click('#tab-affinity');
    await page.selectOption('[data-testid="pve-major-select"]', '8');
    await page.click('[data-testid="translate-ha-btn"]');
    await page.waitForSelector('[data-testid="ha-groups-table"]');
    await page.selectOption('[data-testid="pve-major-select"]', '9');
    await page.click('[data-testid="translate-ha-btn"]');
    await page.waitForSelector('[data-testid="ha-rules-table"]');
    await page.click('#tab-cutover');
    await page.click('[data-testid="calculate-cutover-btn"]');
    await page.waitForSelector('[data-testid="cutover-wave-table"]');
    const [csvDownload] = await Promise.all([
      page.waitForEvent('download'),
      page.click('[data-testid="export-cutover-csv-btn"]'),
    ]);
    assert.ok(csvDownload.suggestedFilename().endsWith('.cutover.csv'));

    // 2. Upload real fixtures: RVTools XLSX, Multi-CSV bundle, VMX
    await page.click('#tab-import');
    const fileInput = page.locator('[data-testid="file-upload-input"]');

    await fileInput.setInputFiles(join(FIXTURES_DIR, 'rvtools_xlsx/sample_rvtools.xlsx'));
    await page.locator('[data-testid="parse-stats"]', { hasText: /xlsx/i }).waitFor({ timeout: 10_000 });

    await fileInput.setInputFiles([
      join(FIXTURES_DIR, 'rvtools_csv/vInfo.csv'),
      join(FIXTURES_DIR, 'rvtools_csv/vDisk.csv'),
      join(FIXTURES_DIR, 'rvtools_csv/vNetwork.csv'),
    ]);
    await page.locator('[data-testid="parse-stats"]', { hasText: /csv/i }).waitFor({ timeout: 10_000 });

    await fileInput.setInputFiles(join(FIXTURES_DIR, 'vmx/sample_uefi_multi.vmx'));
    await page.locator('[data-testid="parse-stats"]', { hasText: /vmx/i }).waitFor({ timeout: 10_000 });

    // 3. Error case: upload invalid/corrupt bytes and verify honest error state
    await fileInput.setInputFiles({
      name: 'corrupt.xlsx',
      mimeType: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
      buffer: Buffer.from('not-a-valid-xlsx-zip-payload'),
    });
    await page.waitForSelector('[data-testid="planner-error"]');
    const errorText = await page.locator('[data-testid="planner-error"]').innerText();
    assert.ok(errorText.length > 10, 'Fehlermeldung muss nicht-leer sein');

    // 4. Warm mode disabled with explicit reason
    const warmRadio = page.locator('[data-testid="warm-mode-option"] input[type="radio"]');
    assert.equal(await warmRadio.isDisabled(), true, 'Warm-Mode Radio muss deaktiviert sein');
    const warmText = await page.locator('[data-testid="warm-mode-option"]').innerText();
    assert.match(warmText, /VDDK\/CBT/i);

    // 5. Theme toggle (Light <-> Dark)
    const themeBefore = await page.evaluate(() => document.documentElement.dataset.theme);
    await page.click('[data-testid="theme-toggle"]');
    const themeAfter = await page.evaluate(() => ({
      theme: document.documentElement.dataset.theme,
      colorScheme: document.documentElement.style.colorScheme,
    }));
    assert.notEqual(themeAfter.theme, themeBefore, 'Theme-Toggle muss data-theme umschalten');
    assert.equal(themeAfter.colorScheme, themeAfter.theme, 'color-scheme muss zum Theme passen');

    // 6. Download-Hub renders exact Docker command
    await page.getByRole('button', { name: 'Download-Hub' }).click();
    await page.waitForSelector('[data-testid="download-hub"]');
    const dockerCmd = await page.locator('[data-testid="docker-run-command"]').innerText();
    assert.equal(
      dockerCmd.trim(),
      'docker run --rm -p 127.0.0.1:8080:8080 -v migrate-data:/data zerolog/migrate-runner:<version>',
    );

    // 7. Mobile 360px and Desktop 1280px responsive checks
    await page.setViewportSize({ width: 360, height: 800 });
    const mobileOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    assert.ok(
      mobileOverflow <= 2,
      `360px Mobile-Ansicht hat unerwarteten horizontalen Ueberlauf: ${mobileOverflow}px`,
    );

    await page.setViewportSize({ width: 1280, height: 800 });
    const desktopOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    assert.ok(
      desktopOverflow <= 2,
      `1280px Desktop-Ansicht hat unerwarteten horizontalen Ueberlauf: ${desktopOverflow}px`,
    );

    // Collect CSP violations
    const observedCsp = await page.evaluate(() => window.__cspViolations || []);
    cspViolations.push(...observedCsp);

    // Zero localStorage leakage by default
    const localStorageKeys = await page.evaluate(() => Object.keys(window.localStorage));
    assert.deepEqual(localStorageKeys, [], 'localStorage muss standardmaessig leer bleiben');

    assert.deepEqual(cspViolations, [], `CSP-Verstoesse gefunden: ${JSON.stringify(cspViolations)}`);
    assert.deepEqual(pageErrors, [], `Page-Errors gefunden: ${JSON.stringify(pageErrors)}`);
    assert.deepEqual(consoleErrors, [], `Console-Errors gefunden: ${JSON.stringify(consoleErrors)}`);
    assert.deepEqual(
      postInitRequests,
      [],
      `Zero-Upload Privacy-Test fehlgeschlagen! Ausgehende Requests nach Init: ${JSON.stringify(postInitRequests)}`,
    );

    console.log(
      'E2E Privacy & Offline Suite PASSED: 0 post-init network requests, 0 CSP violations, 0 console errors.',
    );
  } finally {
    if (browser) await browser.close();
    server.closeAllConnections?.();
    server.close();
  }
}

run().catch((err) => {
  console.error('E2E Privacy & Offline Suite FAILED:', err);
  process.exit(1);
});
