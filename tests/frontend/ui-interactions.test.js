const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');

const publicDirectory = path.join(__dirname, '..', '..', 'public');
const appScript = fs.readFileSync(path.join(publicDirectory, 'app.js'), 'utf8');
const html = fs.readFileSync(path.join(publicDirectory, 'index.html'), 'utf8');
const css = fs.readFileSync(path.join(publicDirectory, 'styles.css'), 'utf8');

class MockElement {
  constructor(tagName = 'div', id = '') {
    this.tagName = tagName;
    this.id = id;
    this.children = [];
    this.listeners = {};
    this.attributes = {};
    this.dataset = {};
    this.style = {};
    this.className = '';
    this.textContent = '';
    this.value = '';
    this.checked = false;
    this.disabled = false;
    this.hidden = false;
  }

  addEventListener(name, callback) { this.listeners[name] = callback; }
  setAttribute(name, value) { this.attributes[name] = value; }
  getAttribute(name) { return this.attributes[name] ?? null; }
  removeAttribute(name) { delete this.attributes[name]; }
  append(...elements) { this.children.push(...elements); }
  replaceChildren(...elements) { this.children = []; this.append(...elements); }
  contains(element) { return this.children.includes(element); }
  reportValidity() { return this.valid; }
}

function jsonResponse(data, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => 'application/json' },
    async json() { return data; },
  };
}

function deferred() {
  let resolve;
  const promise = new Promise((done) => { resolve = done; });
  return { promise, resolve };
}

function createDashboard(fetchImplementation) {
  const ids = [
    'overview', 'new-scan', 'scan-history', 'scan-details',
    'scan-form', 'start-scan-button', 'target-url', 'authorization-confirmation', 'scan-state',
    'scan-history-rows', 'previous-page', 'next-page', 'page-status', 'scan-details-empty',
    'scan-metadata', 'findings-empty', 'scan-findings', 'download-report-button', 'report-download-state',
    'dashboard-stats-state', 'total-scans',
    'completed-scans', 'failed-scans', 'critical-findings', 'high-findings', 'medium-findings',
    'low-findings', 'info-findings', 'recent-scans', 'recent-scans-empty',
    'severity-empty-state',
    ...['critical', 'high', 'medium', 'low', 'info'].flatMap((severity) => [
      `${severity}-percentage`, `${severity}-severity-bar`, `${severity}-severity-fill`,
    ]),
  ];
  const elements = Object.fromEntries(ids.map((id) => [id, new MockElement('div', id)]));
  elements['download-report-button'].hidden = true;
  elements['report-download-state'].hidden = true;
  elements['severity-empty-state'].hidden = true;
  elements['scan-form'].tagName = 'form';
  elements['scan-form'].valid = true;
  elements['scan-history-rows'].tagName = 'tbody';
  const links = ['#overview', '#new-scan', '#scan-history', '#scan-details'].map((hash) => {
    const link = new MockElement('a');
    link.hash = hash;
    return link;
  });
  const windowListeners = {};

  const context = {
    document: {
      getElementById(id) { return elements[id]; },
      createElement(tagName) { return new MockElement(tagName); },
      querySelectorAll() { return links; },
    },
    window: {
      location: { hash: '' },
      innerWidth: 1440,
      addEventListener(name, callback) { windowListeners[name] = callback; },
    },
    fetch: fetchImplementation,
    Intl,
    Date,
    Number,
    setTimeout,
  };

  vm.runInNewContext(appScript, context, { filename: 'public/app.js' });
  return { elements, links, window: context.window, windowListeners };
}

async function waitFor(predicate, message) {
  for (let attempt = 0; attempt < 500; attempt += 1) {
    if (predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 1));
  }
  assert.fail(`Timed out waiting for ${message}`);
}

test('scan form blocks invalid input and missing authorization before making a request', async () => {
  let postCount = 0;
  const dashboard = createDashboard(async (url, options = {}) => {
    if (url === '/api/scans?limit=100&offset=0') {
      return jsonResponse({ success: true, data: { scans: [], pagination: { limit: 100, offset: 0 } } });
    }
    if (url === '/api/scans' && options.method === 'POST') postCount += 1;
    throw new Error(`Unexpected API request: ${url}`);
  });
  await waitFor(() => dashboard.elements['dashboard-stats-state'].textContent === 'No scans have been saved yet.', 'initial dashboard');

  dashboard.elements['scan-form'].valid = false;
  await dashboard.elements['scan-form'].listeners.submit({ preventDefault() {} });
  dashboard.elements['scan-form'].valid = true;
  dashboard.elements['authorization-confirmation'].checked = false;
  await dashboard.elements['scan-form'].listeners.submit({ preventDefault() {} });

  assert.equal(postCount, 0);
  assert.match(html, /id="target-url"[^>]*type="url"[^>]*required/);
  assert.match(html, /id="authorization-confirmation"[^>]*type="checkbox"[^>]*required/);
});

test('valid submission disables duplicates, shows progress, then restores the button on success', async () => {
  const post = deferred();
  let postCount = 0;
  const dashboard = createDashboard(async (url, options = {}) => {
    if (url === '/api/scans?limit=100&offset=0') {
      return jsonResponse({ success: true, data: { scans: [], pagination: { limit: 100, offset: 0 } } });
    }
    if (url === '/api/scans' && options.method === 'POST') {
      postCount += 1;
      return post.promise;
    }
    throw new Error(`Unexpected API request: ${url}`);
  });
  await waitFor(() => dashboard.elements['dashboard-stats-state'].textContent === 'No scans have been saved yet.', 'initial dashboard');

  dashboard.elements['target-url'].value = 'https://authorized.example';
  dashboard.elements['authorization-confirmation'].checked = true;
  const submit = dashboard.elements['scan-form'].listeners.submit;
  const firstSubmission = submit({ preventDefault() {} });
  await waitFor(() => dashboard.elements['start-scan-button'].disabled, 'disabled submit button');
  assert.match(dashboard.elements['scan-state'].textContent, /Scan is running/);
  assert.equal(dashboard.elements['scan-state'].dataset.state, 'loading');
  assert.equal(dashboard.elements['scan-state'].attributes['aria-busy'], 'true');

  await submit({ preventDefault() {} });
  assert.equal(postCount, 1, 'a second submission must not start while the first is pending');

  post.resolve(jsonResponse({
    success: true,
    data: {
      scan: {
        id: 12,
        target: 'https://authorized.example',
        scan_type: 'website',
        status: 'completed',
        created_at: '2026-11-17T10:00:00.000Z',
        completed_at: '2026-11-17T10:00:01.000Z',
        findings: [],
      },
    },
  }, 201));
  await firstSubmission;

  assert.match(dashboard.elements['scan-state'].textContent, /completed successfully/);
  assert.equal(dashboard.elements['start-scan-button'].disabled, false);
  assert.equal(dashboard.elements['total-scans'].textContent, '1');
  assert.equal(dashboard.elements['scan-state'].dataset.state, 'success');
  assert.equal(dashboard.elements['scan-state'].attributes['aria-busy'], 'false');
});

test('failed submission shows a safe message and restores the submit button', async () => {
  const dashboard = createDashboard(async (url, options = {}) => {
    if (url === '/api/scans?limit=100&offset=0') {
      return jsonResponse({ success: true, data: { scans: [], pagination: { limit: 100, offset: 0 } } });
    }
    if (url === '/api/scans' && options.method === 'POST') {
      throw new Error('Private server path /srv/securetrace/data.db');
    }
    throw new Error(`Unexpected API request: ${url}`);
  });
  await waitFor(() => dashboard.elements['dashboard-stats-state'].textContent === 'No scans have been saved yet.', 'initial dashboard');

  dashboard.elements['target-url'].value = 'https://authorized.example';
  dashboard.elements['authorization-confirmation'].checked = true;
  await dashboard.elements['scan-form'].listeners.submit({ preventDefault() {} });

  assert.match(dashboard.elements['scan-state'].textContent, /could not complete the scan/i);
  assert.equal(dashboard.elements['scan-state'].textContent.includes('/srv/securetrace'), false);
  assert.equal(dashboard.elements['start-scan-button'].disabled, false);
  assert.equal(dashboard.elements['scan-state'].dataset.state, 'error');
  assert.equal(dashboard.elements['scan-state'].attributes['aria-busy'], 'false');
});

test('scan history pagination shows the next and previous pages with correct button states', async () => {
  const scans = Array.from({ length: 21 }, (_, index) => ({
    id: index + 1,
    target: `https://site-${index + 1}.example`,
    scan_type: 'website',
    status: 'completed',
    created_at: `2026-11-17T10:00:${String(index).padStart(2, '0')}.000Z`,
    completed_at: `2026-11-17T10:01:${String(index).padStart(2, '0')}.000Z`,
  }));
  const dashboard = createDashboard(async (url) => {
    const requestUrl = new URL(`http://securetrace.local${url}`);
    if (requestUrl.pathname === '/api/scans') {
      const offset = Number(requestUrl.searchParams.get('offset'));
      const limit = Number(requestUrl.searchParams.get('limit'));
      return jsonResponse({
        success: true,
        data: { scans: scans.slice(offset, offset + limit), pagination: { limit, offset } },
      });
    }
    const findingMatch = requestUrl.pathname.match(/^\/api\/scans\/(\d+)\/findings$/);
    if (findingMatch) {
      return jsonResponse({ success: true, data: { scan_id: Number(findingMatch[1]), findings: [] } });
    }
    throw new Error(`Unexpected API request: ${url}`);
  });
  await waitFor(() => dashboard.elements['dashboard-stats-state'].textContent === 'Statistics include all scans in history.', 'dashboard statistics');

  const rows = dashboard.elements['scan-history-rows'];
  assert.equal(rows.children.length, 20);
  assert.equal(rows.children[0].children[0].textContent, '21');
  assert.equal(dashboard.elements['previous-page'].disabled, true);
  assert.equal(dashboard.elements['next-page'].disabled, false);

  dashboard.elements['next-page'].listeners.click();
  assert.equal(dashboard.elements['page-status'].textContent, 'Page 2');
  assert.equal(rows.children.length, 1);
  assert.equal(rows.children[0].children[0].textContent, '1');
  assert.equal(dashboard.elements['previous-page'].disabled, false);
  assert.equal(dashboard.elements['next-page'].disabled, true);

  dashboard.elements['previous-page'].listeners.click();
  assert.equal(dashboard.elements['page-status'].textContent, 'Page 1');
  assert.equal(rows.children.length, 20);
});

test('navigation updates its current-page marker and responsive layout rules cover requested widths', () => {
  const dashboard = createDashboard(async () => jsonResponse({ success: true, data: { scans: [] } }));
  assert.equal(dashboard.elements.overview.hidden, false);
  assert.equal(dashboard.elements['new-scan'].hidden, true, 'navigation initializes from the default overview route');
  dashboard.window.location.hash = '#scan-history';
  dashboard.windowListeners.hashchange();

  assert.equal(dashboard.links.find((link) => link.hash === '#scan-history').attributes['aria-current'], 'page');
  assert.equal(dashboard.links.find((link) => link.hash === '#overview').attributes['aria-current'], undefined);
  assert.equal(dashboard.elements['scan-history'].hidden, false);
  assert.equal(dashboard.elements.overview.hidden, true, 'only the selected page is visible');
  assert.equal(dashboard.elements['scan-details'].hidden, true);
  const breakpoints = Array.from(css.matchAll(/@media\s*\(max-width:\s*(\d+)px\)/g), (match) => Number(match[1]));
  assert.deepEqual(breakpoints.sort((left, right) => right - left), [1150, 850, 520]);
  assert.deepEqual(breakpoints.filter((width) => width >= 1920), [], '1920px retains the desktop base layout');
  assert.deepEqual(breakpoints.filter((width) => width >= 768), [1150, 850], '768px uses the single-column tablet layout');
  assert.deepEqual(breakpoints.filter((width) => width >= 390), [1150, 850, 520], '390px uses the mobile layout');
  assert.match(css, /\.severity-list\s*\{[^}]*display:\s*grid;[^}]*gap:\s*0/);
  assert.match(css, /\.severity-critical\s*\{[^}]*--severity-color:\s*var\(--critical\)/);
  assert.match(css, /\.severity-track\s*\{[^}]*height:\s*6px/);
  assert.match(css, /@media\s*\(max-width:\s*1150px\)[\s\S]*?#overview\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\)/);
  assert.match(css, /@media\s*\(max-width:\s*850px\)[\s\S]*?\.sidebar nav ul\s*\{[^}]*grid-template-columns:\s*repeat\(4,/);
  assert.match(css, /@media\s*\(max-width:\s*520px\)[\s\S]*?\.sidebar nav ul\s*\{[^}]*grid-template-columns:\s*repeat\(2,/);
  assert.match(css, /#scan-state\.state-loading::before[\s\S]*?animation:\s*scan-spinner/);
  assert.match(css, /\.sidebar nav a \.nav-label\s*\{/);
  assert.doesNotMatch(css, /sidebar-collapsed/);
  assert.match(css, /@media\s*\(prefers-reduced-motion:\s*reduce\)/);
  assert.match(css, /\.table-container\s*\{[^}]*overflow-x:\s*auto/s);
  assert.match(css, /\.table-container:focus-visible\s*\{[^}]*outline:/s);
  assert.doesNotMatch(css, /\.sidebar nav ul\s*\{[^}]*overflow-x:\s*auto/s);
  assert.match(html, /id="scan-state"[^>]*>Ready\./);
  assert.doesNotMatch(html, /Scan submission will be available in a later dashboard update/);
  assert.equal((html.match(/<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">/g) || []).length, 4);
  for (const label of ['Dashboard', 'New Scan', 'Scan History', 'Scan Details']) {
    assert.match(html, new RegExp(`<span class="nav-label">${label}</span>`));
  }
  assert.match(html, /<tbody id="recent-scans"><\/tbody>/);
  assert.match(html, /<th scope="col">Scan ID<\/th>[\s\S]*?<th scope="col">Target<\/th>[\s\S]*?<th scope="col">Created<\/th>[\s\S]*?<th scope="col">Status<\/th>/);
});

test('opening a scan detail selects the details route and synchronizes its visible page and navigation', async () => {
  const dashboard = createDashboard(async (url) => {
    if (url === '/api/scans?limit=100&offset=0') {
      return jsonResponse({ success: true, data: { scans: [], pagination: { limit: 100, offset: 0 } } });
    }
    if (url === '/api/scans/23') {
      return jsonResponse({ success: true, data: { scan: {
        id: 23, target: 'https://safe.example', status: 'completed',
        created_at: '2026-12-01T12:00:00.000Z', completed_at: '2026-12-01T12:00:02.000Z',
      } } });
    }
    if (url === '/api/scans/23/findings') {
      return jsonResponse({ success: true, data: { scan_id: 23, findings: [] } });
    }
    throw new Error(`Unexpected API request: ${url}`);
  });
  await waitFor(() => dashboard.elements['dashboard-stats-state'].textContent === 'No scans have been saved yet.', 'initial dashboard');

  const rows = dashboard.elements['scan-history-rows'];
  const button = new MockElement('button');
  button.dataset.scanId = '23';
  rows.append(button);
  await rows.listeners.click({
    currentTarget: rows,
    target: { closest: () => button },
  });
  await waitFor(() => dashboard.elements['scan-metadata'].children.length > 0, 'selected scan metadata');

  assert.equal(dashboard.window.location.hash, '#scan-details');
  assert.equal(dashboard.elements['scan-details'].hidden, false);
  assert.equal(dashboard.elements.overview.hidden, true);
  assert.equal(dashboard.links.find((link) => link.hash === '#scan-details').attributes['aria-current'], 'page');
  assert.equal(dashboard.links.find((link) => link.hash === '#overview').attributes['aria-current'], undefined);
  assert.equal(dashboard.elements['scan-metadata'].children[0].textContent, 'Scan ID');
});

test('an unknown URL fragment returns the application to the overview route', () => {
  const dashboard = createDashboard(async () => jsonResponse({ success: true, data: { scans: [] } }));
  dashboard.window.location.hash = '#unknown-page';
  dashboard.windowListeners.hashchange();

  assert.equal(dashboard.window.location.hash, '#overview');
  assert.equal(dashboard.elements.overview.hidden, false);
  assert.equal(dashboard.links.find((link) => link.hash === '#overview').attributes['aria-current'], 'page');
  assert.equal(dashboard.links.find((link) => link.hash === '#scan-details').attributes['aria-current'], undefined);
});

test('browser back and forward fragment changes keep the visible view and current link synchronized', () => {
  const dashboard = createDashboard(async () => jsonResponse({ success: true, data: { scans: [] } }));
  const navigate = (hash) => {
    dashboard.window.location.hash = hash;
    dashboard.windowListeners.hashchange();
  };

  navigate('#new-scan');
  navigate('#scan-history');
  assert.equal(dashboard.elements['scan-history'].hidden, false);

  navigate('#new-scan'); // Browser Back.
  assert.equal(dashboard.elements['new-scan'].hidden, false);
  assert.equal(dashboard.links.find((link) => link.hash === '#new-scan').attributes['aria-current'], 'page');
  assert.equal(dashboard.elements['scan-history'].hidden, true);

  navigate('#scan-history'); // Browser Forward.
  assert.equal(dashboard.elements['scan-history'].hidden, false);
  assert.equal(dashboard.links.find((link) => link.hash === '#scan-history').attributes['aria-current'], 'page');
  assert.equal(dashboard.elements['new-scan'].hidden, true);
});

test('sidebar stays expanded with visible labels and the mobile layout retains all navigation destinations', () => {
  assert.equal((html.match(/class="nav-label"/g) || []).length, 4);
  assert.equal((html.match(/<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">/g) || []).length, 4);
  assert.match(css, /\.sidebar nav a \.nav-label\s*\{[^}]*display:\s*inline/s);
  assert.match(css, /@media\s*\(max-width:\s*850px\)[\s\S]*?\.sidebar nav ul\s*\{[^}]*grid-template-columns:\s*repeat\(4,/);
  assert.match(css, /@media\s*\(max-width:\s*520px\)[\s\S]*?\.sidebar nav ul\s*\{[^}]*grid-template-columns:\s*repeat\(2,/);
  assert.doesNotMatch(css, /sidebar-collapsed/);
});
