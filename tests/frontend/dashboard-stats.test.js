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
  }

  addEventListener(name, callback) { this.listeners[name] = callback; }
  setAttribute(name, value) { this.attributes[name] = value; }
  getAttribute(name) { return this.attributes[name] ?? null; }
  removeAttribute(name) { delete this.attributes[name]; }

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

  closest(selector) {
    if (selector === 'button[data-scan-id]'
      && this.tagName === 'button' && this.dataset.scanId !== undefined) return this;
    return this.parentElement ? this.parentElement.closest(selector) : null;
  }

  reportValidity() { return true; }
}

function jsonResponse(data, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: () => 'application/json' },
    async json() { return data; },
  };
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
  elements['severity-empty-state'].hidden = true;
  elements['scan-form'].tagName = 'form';
  elements['scan-history-rows'].tagName = 'tbody';
  elements['recent-scans'].tagName = 'tbody';

  const context = {
    document: {
      getElementById(id) { return elements[id]; },
      createElement(tagName) { return new MockElement(tagName); },
      querySelectorAll() { return []; },
    },
    window: { location: { hash: '' }, innerWidth: 1440, addEventListener() {} },
    fetch: fetchImplementation,
    Intl,
    Date,
    Number,
    setTimeout,
  };

  vm.runInNewContext(appScript, context, { filename: 'public/app.js' });
  return { elements, context };
}

function createScan(id, status = 'completed') {
  const createdAt = new Date(Date.UTC(2026, 0, 1, 0, 0, id)).toISOString();
  const completedAt = status === 'completed'
    ? new Date(Date.UTC(2026, 0, 1, 0, 1, id)).toISOString()
    : null;
  return {
    id,
    target: `https://target-${id}.example`,
    scan_type: 'website',
    status,
    created_at: createdAt,
    completed_at: completedAt,
  };
}

function flattenText(element) {
  return `${element.textContent}${element.children.map(flattenText).join('')}`;
}

async function waitFor(testFunction, description) {
  for (let attempt = 0; attempt < 500; attempt += 1) {
    if (testFunction()) return;
    await new Promise((resolve) => setTimeout(resolve, 1));
  }
  assert.fail(`Timed out waiting for ${description}`);
}

test('calculates global counts across history pages with at most four findings requests at once', async () => {
  const scans = Array.from({ length: 101 }, (_, index) => {
    const id = index + 1;
    const status = id % 7 === 0 ? 'failed' : (id % 3 === 0 ? 'running' : 'completed');
    return createScan(id, status);
  });
  const severityNames = ['critical', 'high', 'medium', 'low', 'info'];
  const expectedSeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let activeFindingsRequests = 0;
  let maximumActiveFindingsRequests = 0;
  const requests = [];

  scans.forEach((scan) => {
    const severity = severityNames[(scan.id - 1) % severityNames.length];
    expectedSeverity[severity] += 1;
  });

  const dashboard = createDashboard(async (url) => {
    requests.push(url);
    const query = new URL(`http://securetrace.local${url}`);
    if (query.pathname === '/api/scans') {
      const offset = Number(query.searchParams.get('offset'));
      const limit = Number(query.searchParams.get('limit'));
      const page = scans.slice(offset, offset + limit);
      return jsonResponse({ success: true, data: { scans: page, pagination: { limit, offset } } });
    }

    const findingsMatch = query.pathname.match(/^\/api\/scans\/(\d+)\/findings$/);
    if (findingsMatch) {
      const scanId = Number(findingsMatch[1]);
      activeFindingsRequests += 1;
      maximumActiveFindingsRequests = Math.max(maximumActiveFindingsRequests, activeFindingsRequests);
      await new Promise((resolve) => setTimeout(resolve, 2));
      activeFindingsRequests -= 1;
      return jsonResponse({
        success: true,
        data: {
          scan_id: scanId,
          findings: [{ severity: severityNames[(scanId - 1) % severityNames.length] }],
        },
      });
    }

    throw new Error(`Unexpected mocked request: ${url}`);
  });

  await waitFor(() => dashboard.elements['dashboard-stats-state'].textContent === 'Statistics include all scans in history.', 'complete dashboard statistics');

  assert.equal(requests.filter((url) => url.startsWith('/api/scans?')).length, 2);
  assert.ok(requests.includes('/api/scans?limit=100&offset=0'));
  assert.ok(requests.includes('/api/scans?limit=100&offset=100'));
  assert.equal(dashboard.elements['total-scans'].textContent, '101');
  assert.equal(dashboard.elements['completed-scans'].textContent, String(scans.filter((scan) => scan.status === 'completed').length));
  assert.equal(dashboard.elements['failed-scans'].textContent, String(scans.filter((scan) => scan.status === 'failed').length));
  Object.entries(expectedSeverity).forEach(([severity, count]) => {
    const elementId = severity === 'info' ? 'info-findings' : `${severity}-findings`;
    assert.equal(dashboard.elements[elementId].textContent, String(count));
    const percentage = Math.round((count / scans.length) * 100);
    assert.equal(dashboard.elements[`${severity}-percentage`].textContent, `${percentage}%`);
    assert.equal(dashboard.elements[`${severity}-severity-fill`].style.width, `${percentage}%`);
    assert.equal(dashboard.elements[`${severity}-severity-bar`].attributes['aria-valuenow'], String(percentage));
  });
  assert.equal(dashboard.elements['severity-empty-state'].hidden, true);
  assert.ok(maximumActiveFindingsRequests <= 4);
  assert.ok(maximumActiveFindingsRequests > 1);
  assert.equal(dashboard.elements['recent-scans'].children.length, 5);
  assert.match(flattenText(dashboard.elements['recent-scans']), /https:\/\/target-/);
  assert.equal(dashboard.elements['recent-scans'].children[0].children[0].textContent, '101');
  assert.equal(dashboard.elements['recent-scans'].children[0].children[1].textContent, 'https://target-101.example');
  assert.equal(dashboard.elements['recent-scans'].children[0].children[4].children[0].textContent, 'View Details');
  const recentStatuses = new Set(dashboard.elements['recent-scans'].children.map((row) => row.children[3].children[0].textContent));
  assert.ok(recentStatuses.has('running'), 'recent activity includes running scans');
  assert.ok(recentStatuses.has('failed'), 'recent activity includes failed scans');
});

test('shows zero counts and an empty activity message when history is empty', async () => {
  let findingsRequests = 0;
  const dashboard = createDashboard(async (url) => {
    if (url === '/api/scans?limit=100&offset=0') {
      return jsonResponse({ success: true, data: { scans: [], pagination: { limit: 100, offset: 0 } } });
    }
    if (url.endsWith('/findings')) findingsRequests += 1;
    throw new Error(`Unexpected mocked request: ${url}`);
  });

  await waitFor(() => dashboard.elements['dashboard-stats-state'].textContent === 'No scans have been saved yet.', 'empty dashboard state');

  for (const id of ['total-scans', 'completed-scans', 'failed-scans', 'critical-findings', 'high-findings', 'medium-findings', 'low-findings', 'info-findings']) {
    assert.equal(dashboard.elements[id].textContent, '0');
  }
  assert.equal(dashboard.elements['recent-scans-empty'].textContent, 'No scans have been saved yet.');
  assert.equal(dashboard.elements['recent-scans'].children.length, 0);
  assert.equal(dashboard.elements['severity-empty-state'].hidden, false);
  for (const severity of ['critical', 'high', 'medium', 'low', 'info']) {
    assert.equal(dashboard.elements[`${severity}-percentage`].textContent, '0%');
    assert.equal(dashboard.elements[`${severity}-severity-fill`].style.width, '0%');
  }
  assert.equal(findingsRequests, 0);
});

test('does not present partial severity totals when one scan findings request fails', async () => {
  const scans = [createScan(1), createScan(2), createScan(3)];
  const dashboard = createDashboard(async (url) => {
    if (url === '/api/scans?limit=100&offset=0') {
      return jsonResponse({ success: true, data: { scans, pagination: { limit: 100, offset: 0 } } });
    }
    const match = url.match(/^\/api\/scans\/(\d+)\/findings$/);
    if (!match) throw new Error(`Unexpected mocked request: ${url}`);
    if (match[1] === '2') {
      return jsonResponse({ success: false, error: { code: 'INTERNAL_ERROR', message: 'private SQL detail' } }, 500);
    }
    return jsonResponse({ success: true, data: { scan_id: Number(match[1]), findings: [{ severity: 'critical' }] } });
  });

  await waitFor(() => dashboard.elements['dashboard-stats-state'].textContent.includes('could not be calculated completely'), 'findings failure state');

  assert.equal(dashboard.elements['total-scans'].textContent, '3');
  for (const id of ['critical-findings', 'high-findings', 'medium-findings', 'low-findings', 'info-findings']) {
    assert.equal(dashboard.elements[id].textContent, '—');
  }
  assert.equal(dashboard.elements['critical-percentage'].textContent, '—');
  assert.equal(dashboard.elements['severity-empty-state'].hidden, true);
  assert.equal(flattenText(dashboard.elements['dashboard-stats-state']).includes('private SQL detail'), false);
  assert.equal(dashboard.elements['recent-scans'].children.length, 3);
});

test('renders untrusted history values as text in the table and recent activity', async () => {
  const unsafeTarget = '<img src=x onerror=alert(1)>';
  const dashboard = createDashboard(async (url) => {
    if (url === '/api/scans?limit=100&offset=0') {
      return jsonResponse({
        success: true,
        data: { scans: [{ ...createScan(4), target: unsafeTarget }], pagination: { limit: 100, offset: 0 } },
      });
    }
    if (url === '/api/scans/4/findings') {
      return jsonResponse({ success: true, data: { scan_id: 4, findings: [] } });
    }
    throw new Error(`Unexpected mocked request: ${url}`);
  });

  await waitFor(() => dashboard.elements['dashboard-stats-state'].textContent === 'Statistics include all scans in history.', 'safe rendering check');

  const tableRow = dashboard.elements['scan-history-rows'].children[0];
  assert.equal(tableRow.children[1].textContent, unsafeTarget);
  assert.equal(tableRow.children[1].children.length, 0);
  const recentItem = dashboard.elements['recent-scans'].children[0];
  assert.ok(flattenText(recentItem).includes(unsafeTarget));
  assert.equal(recentItem.children[1].children.length, 0);
});

test('shows and refreshes a persisted failed scan without exposing internal error text', async () => {
  const requests = [];
  const dashboard = createDashboard(async (url, options = {}) => {
    requests.push({ url, options });

    if (url === '/api/scans' && options.method === 'POST') {
      return jsonResponse({
        success: false,
        error: {
          code: 'UPSTREAM_SCAN_FAILED',
          message: 'Private database path /srv/securetrace/data.sqlite',
          scan_id: 23,
        },
      }, 502);
    }

    if (url === '/api/scans?limit=100&offset=0') {
      const failedScan = requests.filter((request) => request.url === url).length > 1
        ? [createScan(23, 'failed')]
        : [];
      return jsonResponse({
        success: true,
        data: { scans: failedScan, pagination: { limit: 100, offset: 0 } },
      });
    }

    if (url === '/api/scans/23/findings') {
      return jsonResponse({ success: true, data: { scan_id: 23, findings: [] } });
    }

    throw new Error(`Unexpected mocked request: ${url}`);
  });

  await waitFor(() => dashboard.elements['dashboard-stats-state'].textContent === 'No scans have been saved yet.', 'initial empty history');
  dashboard.elements['target-url'].value = 'https://authorized.example';
  dashboard.elements['authorization-confirmation'].checked = true;
  await dashboard.elements['scan-form'].listeners.submit({ preventDefault() {} });

  assert.equal(requests.filter((request) => request.url === '/api/scans?limit=100&offset=0').length, 2);
  assert.equal(requests[0].url, '/api/scans?limit=100&offset=0');
  assert.deepEqual(JSON.parse(requests.find((request) => request.url === '/api/scans').options.body), {
    target: 'https://authorized.example',
    authorized: true,
  });
  assert.equal(dashboard.elements['total-scans'].textContent, '1');
  assert.equal(dashboard.elements['failed-scans'].textContent, '1');
  assert.match(flattenText(dashboard.elements['scan-history-rows']), /failed/);
  assert.match(dashboard.elements['scan-state'].textContent, /Scan #23 failed and was saved/);
  assert.match(dashboard.elements['scan-state'].textContent, /could not be completed because the target could not be scanned safely/);
  assert.equal(dashboard.elements['scan-state'].textContent.includes('/srv/securetrace'), false);
  assert.equal(dashboard.elements['start-scan-button'].disabled, false);
});

test('ignores invalid scan IDs in failed scan responses', async () => {
  let historyRequests = 0;
  const dashboard = createDashboard(async (url, options = {}) => {
    if (url === '/api/scans?limit=100&offset=0') {
      historyRequests += 1;
      return jsonResponse({ success: true, data: { scans: [], pagination: { limit: 100, offset: 0 } } });
    }
    if (url === '/api/scans' && options.method === 'POST') {
      return jsonResponse({
        success: false,
        error: { code: 'UPSTREAM_SCAN_FAILED', message: 'Internal detail', scan_id: '23' },
      }, 502);
    }
    throw new Error(`Unexpected mocked request: ${url}`);
  });

  await waitFor(() => dashboard.elements['dashboard-stats-state'].textContent === 'No scans have been saved yet.', 'initial history');
  dashboard.elements['target-url'].value = 'https://authorized.example';
  dashboard.elements['authorization-confirmation'].checked = true;
  await dashboard.elements['scan-form'].listeners.submit({ preventDefault() {} });

  assert.equal(historyRequests, 1);
  assert.equal(dashboard.elements['scan-state'].textContent.includes('#23'), false);
  assert.equal(dashboard.elements['scan-state'].textContent.includes('Internal detail'), false);
});
