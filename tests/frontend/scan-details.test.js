const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const test = require('node:test');

const appScript = fs.readFileSync(path.join(__dirname, '../../public/app.js'), 'utf8');

class MockElement {
  constructor(tagName = 'div', id = '') {
    this.tagName = tagName;
    this.id = id;
    this.children = [];
    this.listeners = {};
    this.dataset = {};
    this.attributes = {};
    this.style = {};
    this.className = '';
    this.disabled = false;
    this.hidden = false;
    this.textContent = '';
    this.value = '';
    this.checked = false;
    this.parentElement = null;
    this.href = '';
    this.download = '';
    this.clickCount = 0;
  }

  addEventListener(name, callback) {
    this.listeners[name] = callback;
  }

  setAttribute(name, value) {
    this.attributes[name] = value;
  }

  getAttribute(name) { return this.attributes[name] ?? null; }

  removeAttribute(name) {
    delete this.attributes[name];
  }

  append(...elements) {
    elements.forEach((element) => {
      element.parentElement = this;
      this.children.push(element);
    });
  }

  replaceChildren(...elements) {
    this.children.forEach((child) => { child.parentElement = null; });
    this.children = [];
    this.append(...elements);
  }

  contains(element) {
    return this.children.some((child) => child === element || child.contains(element));
  }

  click() { this.clickCount += 1; }

  remove() {
    if (!this.parentElement) return;
    this.parentElement.children = this.parentElement.children.filter((child) => child !== this);
    this.parentElement = null;
  }

  closest(selector) {
    if (selector === 'button[data-scan-id]'
      && this.tagName === 'button' && this.dataset.scanId !== undefined) {
      return this;
    }
    return this.parentElement ? this.parentElement.closest(selector) : null;
  }

  reportValidity() {
    return true;
  }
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
  let reject;
  const promise = new Promise((resolvePromise, rejectPromise) => {
    resolve = resolvePromise;
    reject = rejectPromise;
  });
  return { promise, resolve, reject };
}

function createDashboard(fetchImplementation) {
  const ids = [
    'scan-form', 'start-scan-button', 'target-url', 'authorization-confirmation',
    'scan-state', 'scan-history-rows', 'previous-page', 'next-page', 'page-status',
    'scan-details-empty', 'scan-metadata', 'findings-empty', 'scan-findings',
    'download-report-button', 'report-download-state',
    'dashboard-stats-state', 'total-scans', 'completed-scans', 'failed-scans',
    'critical-findings', 'high-findings', 'medium-findings', 'low-findings', 'info-findings',
    'recent-scans', 'recent-scans-empty',
    'severity-empty-state',
    ...['critical', 'high', 'medium', 'low', 'info'].flatMap((severity) => [
      `${severity}-percentage`, `${severity}-severity-bar`, `${severity}-severity-fill`,
    ]),
  ];
  const elements = Object.fromEntries(ids.map((id) => [id, new MockElement('div', id)]));
  elements['download-report-button'].hidden = true;
  elements['report-download-state'].hidden = true;
  const createdElements = [];
  const body = new MockElement('body', 'body');
  elements['scan-form'].tagName = 'form';
  elements['scan-history-rows'].tagName = 'tbody';

  const context = {
    document: {
      getElementById(id) { return elements[id]; },
      createElement(tagName) {
        const element = new MockElement(tagName);
        createdElements.push(element);
        return element;
      },
      body,
      querySelectorAll() { return []; },
    },
    window: {
      location: { hash: '' },
      addEventListener() {},
    },
    fetch: fetchImplementation,
    URL: {
      createObjectURL() { return 'blob:securetrace-report'; },
      revokeObjectURL() {},
    },
    Intl,
    Date,
    Number,
  };

  vm.runInNewContext(appScript, context, { filename: 'public/app.js' });

  return { elements, context, createdElements, body };
}

function scan(id, overrides = {}) {
  return {
    id,
    target: `https://site-${id}.example`,
    scan_type: 'website',
    status: 'completed',
    created_at: '2026-11-01T10:00:00.000Z',
    completed_at: '2026-11-01T10:01:00.000Z',
    ...overrides,
  };
}

function finding(scanId, title, overrides = {}) {
  return {
    id: 1,
    scan_id: scanId,
    rule_id: 'WEB-CSP',
    title,
    description: 'Content policy is missing.',
    severity: 'medium',
    evidence: 'No CSP header was returned.',
    recommendation: 'Add a suitable content policy.',
    status: 'open',
    created_at: '2026-11-01T10:00:00.000Z',
    updated_at: '2026-11-01T10:00:00.000Z',
    ...overrides,
  };
}

function findButton(dashboard, scanId) {
  const rows = dashboard.elements['scan-history-rows'].children;
  const row = rows.find((item) => item.children[0].textContent === String(scanId));
  assert.ok(row, `history row for scan ${scanId} should exist`);
  return row.children[4].children[0];
}

function clickDetails(dashboard, scanId) {
  const button = findButton(dashboard, scanId);
  const container = dashboard.elements['scan-history-rows'];
  container.listeners.click({ target: button, currentTarget: container });
}

async function flushPromises() {
  await new Promise((resolve) => setImmediate(resolve));
}

function textContent(element) {
  return `${element.textContent}${element.children.map(textContent).join('')}`;
}

test('View Details requests both endpoints and safely renders scan metadata and finding fields', async () => {
  const unsafeTitle = '<img src=x onerror=alert(1)>';
  const requests = [];
  const dashboard = createDashboard(async (url) => {
    requests.push(url);
    if (url === '/api/scans?limit=100&offset=0') {
      return jsonResponse({ success: true, data: { scans: [scan(7)], pagination: { limit: 20, offset: 0 } } });
    }
    if (url === '/api/scans/7') {
      return jsonResponse({ success: true, data: { scan: scan(7, { target: 'https://stored.example' }) } });
    }
    if (url === '/api/scans/7/findings') {
      return jsonResponse({ success: true, data: { scan_id: 7, findings: [finding(7, unsafeTitle)] } });
    }
    throw new Error(`Unexpected mocked request: ${url}`);
  });

  await flushPromises();
  const button = findButton(dashboard, 7);
  assert.equal(button.textContent, 'View Details');
  assert.equal(dashboard.elements['download-report-button'].hidden, true);
  clickDetails(dashboard, 7);
  await flushPromises();

  assert.ok(requests.includes('/api/scans/7'));
  assert.ok(requests.includes('/api/scans/7/findings'));
  assert.equal(requests.filter((url) => url === '/api/scans/7/findings').length, 1,
    'dashboard statistics and details should share the cached findings response');
  clickDetails(dashboard, 7);
  await flushPromises();
  assert.equal(requests.filter((url) => url === '/api/scans/7').length, 1,
    'reopening details should reuse the cached scan response');
  const metadataText = textContent(dashboard.elements['scan-metadata']);
  assert.match(metadataText, /Scan ID7/);
  assert.match(metadataText, /https:\/\/stored\.example/);
  assert.match(metadataText, /Creation date/);
  assert.match(metadataText, /Completion date/);

  const renderedFindings = dashboard.elements['scan-findings'];
  const findingText = textContent(renderedFindings);
  assert.ok(findingText.includes(unsafeTitle));
  assert.match(findingText, /Finding ID: 1/);
  assert.match(findingText, /Scan ID: 7/);
  assert.match(findingText, /Rule ID: WEB-CSP/);
  assert.match(findingText, /Description: Content policy is missing\./);
  assert.match(findingText, /Evidence: No CSP header was returned\./);
  assert.match(findingText, /Recommendation: Add a suitable content policy\./);
  assert.match(findingText, /Medium/);
  assert.match(findingText, /open/);
  assert.match(findingText, /Created:/);
  assert.match(findingText, /Updated:/);
  assert.equal(renderedFindings.children.length, 1);
  const findingHeader = renderedFindings.children[0].children[0];
  assert.equal(findingHeader.children[0].textContent, unsafeTitle);
  assert.equal(findingHeader.children[0].children.length, 0, 'API title must remain text, not parsed markup');
  assert.equal(findingHeader.children[1].children[0].className, 'severity-badge severity-medium');
  assert.equal(findingHeader.children[1].children[0].attributes['aria-label'], 'Severity: medium');
  assert.equal(findingHeader.children[1].children[1].attributes['aria-label'], 'Status: open');
  assert.equal(findingHeader.children[1].children[2].className, 'finding-rule-badge');
  assert.equal(findingHeader.children[1].children[2].textContent, 'WEB-CSP');
  assert.equal(findingHeader.children[1].children[2].attributes['aria-label'], 'Rule ID: WEB-CSP');
  assert.equal(dashboard.elements['findings-empty'].hidden, true);
  assert.equal(dashboard.elements['download-report-button'].hidden, false);
});

test('download button requests the report for a completed scan and shows a safe error on failure', async () => {
  const requests = [];
  const dashboard = createDashboard(async (url, options = {}) => {
    requests.push({ url, options });
    if (url === '/api/scans?limit=100&offset=0') {
      return jsonResponse({ success: true, data: { scans: [scan(17)], pagination: { limit: 20, offset: 0 } } });
    }
    if (url === '/api/scans/17') return jsonResponse({ success: true, data: { scan: scan(17) } });
    if (url === '/api/scans/17/findings') {
      return jsonResponse({ success: true, data: { scan_id: 17, findings: [] } });
    }
    if (url === '/api/scans/17/report.pdf') {
      return {
        ok: true,
        headers: { get: () => 'application/pdf' },
        async blob() { return new Blob(['%PDF-demo'], { type: 'application/pdf' }); },
      };
    }
    throw new Error(`Unexpected mocked request: ${url}`);
  });

  await flushPromises();
  clickDetails(dashboard, 17);
  await flushPromises();
  const button = dashboard.elements['download-report-button'];
  button.listeners.click({ currentTarget: button });
  await flushPromises();

  assert.equal(requests.filter((item) => item.url === '/api/scans/17/report.pdf').length, 1);
  assert.equal(requests.find((item) => item.url === '/api/scans/17/report.pdf').options.credentials, 'same-origin');
  const download = dashboard.createdElements.find((element) => element.tagName === 'a');
  assert.equal(download.download, 'securetrace-scan-17-report.pdf');
  assert.equal(download.clickCount, 1);
  assert.equal(dashboard.elements['report-download-state'].textContent, 'PDF report downloaded.');
});

test('report download failure does not expose server details and failed scans have no download action', async () => {
  const dashboard = createDashboard(async (url) => {
    if (url === '/api/scans?limit=100&offset=0') {
      return jsonResponse({ success: true, data: { scans: [scan(18, { status: 'failed' })], pagination: { limit: 20, offset: 0 } } });
    }
    if (url === '/api/scans/18') return jsonResponse({ success: true, data: { scan: scan(18, { status: 'failed' }) } });
    if (url === '/api/scans/18/findings') {
      return jsonResponse({ success: true, data: { scan_id: 18, findings: [] } });
    }
    if (url === '/api/scans/18/report.pdf') {
      return { ok: false, headers: { get: () => 'application/json' }, async json() { return { error: 'private SQL details' }; } };
    }
    throw new Error(`Unexpected mocked request: ${url}`);
  });

  await flushPromises();
  clickDetails(dashboard, 18);
  await flushPromises();
  const button = dashboard.elements['download-report-button'];
  assert.equal(button.hidden, true);

  button.hidden = false;
  button.dataset.scanId = '18';
  button.listeners.click({ currentTarget: button });
  await flushPromises();
  assert.equal(dashboard.elements['report-download-state'].textContent, 'The PDF report could not be downloaded. Please try again.');
  assert.equal(dashboard.elements['report-download-state'].textContent.includes('private SQL'), false);
});

test('shows an empty findings state and handles a scan without a completion time', async () => {
  const dashboard = createDashboard(async (url) => {
    if (url === '/api/scans?limit=100&offset=0') {
      return jsonResponse({ success: true, data: { scans: [scan(8)], pagination: { limit: 20, offset: 0 } } });
    }
    if (url === '/api/scans/8') {
      return jsonResponse({ success: true, data: { scan: scan(8, { completed_at: null }) } });
    }
    if (url === '/api/scans/8/findings') {
      return jsonResponse({ success: true, data: { scan_id: 8, findings: [] } });
    }
    throw new Error('Unexpected mocked request.');
  });

  await flushPromises();
  clickDetails(dashboard, 8);
  await flushPromises();

  assert.match(textContent(dashboard.elements['scan-metadata']), /Not completed/);
  assert.equal(dashboard.elements['scan-findings'].children.length, 0);
  assert.equal(dashboard.elements['findings-empty'].hidden, false);
  assert.equal(dashboard.elements['findings-empty'].textContent, 'No security findings were recorded for this scan.');
});

test('shows a safe missing-scan message and does not display server error details', async () => {
  const dashboard = createDashboard(async (url) => {
    if (url === '/api/scans?limit=100&offset=0') {
      return jsonResponse({ success: true, data: { scans: [scan(9)], pagination: { limit: 20, offset: 0 } } });
    }
    return jsonResponse({ success: false, error: { code: 'SCAN_NOT_FOUND', message: 'SQL error at /private/path' } }, 404);
  });

  await flushPromises();
  clickDetails(dashboard, 9);
  await flushPromises();

  assert.match(dashboard.elements['scan-details-empty'].textContent, /could not be found/);
  assert.equal(textContent(dashboard.elements['scan-details-empty']).includes('/private/path'), false);
  assert.equal(dashboard.elements['scan-metadata'].children.length, 0);
  assert.equal(dashboard.elements['scan-findings'].children.length, 0);
});

test('shows a generic message when an API request fails unexpectedly', async () => {
  const dashboard = createDashboard(async (url) => {
    if (url === '/api/scans?limit=100&offset=0') {
      return jsonResponse({ success: true, data: { scans: [scan(10)], pagination: { limit: 20, offset: 0 } } });
    }
    if (url === '/api/scans/10') {
      return jsonResponse({ success: true, data: { scan: scan(10) } });
    }
    return jsonResponse({
      success: false,
      error: { code: 'INTERNAL_ERROR', message: 'Database path /secret/db.sqlite failed' },
    }, 500);
  });

  await flushPromises();
  clickDetails(dashboard, 10);
  await flushPromises();

  assert.match(dashboard.elements['scan-details-empty'].textContent, /could not complete this request/);
  assert.equal(dashboard.elements['scan-details-empty'].textContent.includes('/secret'), false);
  assert.equal(dashboard.elements['findings-empty'].textContent.includes('/secret'), false);
  assert.equal(dashboard.elements['scan-metadata'].children.length, 0);
});

test('ignores late responses from a scan selected before the current scan', async () => {
  const scanOneDetails = deferred();
  const scanOneFindings = deferred();
  const requests = [];
  const dashboard = createDashboard((url) => {
    requests.push(url);
    if (url === '/api/scans?limit=100&offset=0') {
      return Promise.resolve(jsonResponse({
        success: true,
        data: { scans: [scan(1), scan(2)], pagination: { limit: 20, offset: 0 } },
      }));
    }
    if (url === '/api/scans/1') return scanOneDetails.promise;
    if (url === '/api/scans/1/findings') return scanOneFindings.promise;
    if (url === '/api/scans/2') return Promise.resolve(jsonResponse({ success: true, data: { scan: scan(2) } }));
    if (url === '/api/scans/2/findings') {
      return Promise.resolve(jsonResponse({ success: true, data: { scan_id: 2, findings: [finding(2, 'Current scan finding')] } }));
    }
    if (url === '/api/scans/1/findings') {
      return Promise.resolve(jsonResponse({ success: true, data: { scan_id: 1, findings: [finding(1, 'Stale scan finding')] } }));
    }
    throw new Error(`Unexpected mocked request: ${url}`);
  });

  await flushPromises();
  clickDetails(dashboard, 1);
  clickDetails(dashboard, 2);
  await flushPromises();

  scanOneDetails.resolve(jsonResponse({ success: true, data: { scan: scan(1) } }));
  scanOneFindings.resolve(jsonResponse({ success: true, data: { scan_id: 1, findings: [finding(1, 'Stale scan finding')] } }));
  await flushPromises();

  assert.ok(requests.includes('/api/scans/1'));
  assert.ok(requests.includes('/api/scans/1/findings'));
  assert.ok(requests.includes('/api/scans/2'));
  assert.ok(requests.includes('/api/scans/2/findings'));
  assert.match(textContent(dashboard.elements['scan-metadata']), /Scan ID2/);
  assert.match(textContent(dashboard.elements['scan-findings']), /Current scan finding/);
  assert.equal(textContent(dashboard.elements['scan-findings']).includes('Stale scan finding'), false);
});
