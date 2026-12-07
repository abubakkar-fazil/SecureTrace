(function () {
  'use strict';

  const HTTP_ERROR_MESSAGES = {
    400: 'The request was not accepted. Check the information and try again.',
    404: 'The requested SecureTrace resource was not found.',
    413: 'The request is too large to process.',
    502: 'The remote target could not be reached safely.',
    504: 'The remote target took too long to respond.',
  };

  const API_ERROR_MESSAGES = {
    AUTHORIZATION_REQUIRED: 'Confirm that you are authorized to scan this website.',
    INVALID_TARGET: 'Enter a valid HTTP or HTTPS website address that is allowed for scanning.',
    UNSAFE_TARGET: 'This website address is not allowed for scanning.',
    UNSUPPORTED_PORT: 'This website uses a port that SecureTrace does not support.',
    DNS_RESOLUTION_FAILED: 'SecureTrace could not safely resolve this website address.',
    UPSTREAM_SCAN_FAILED: 'The scan could not be completed because the target could not be scanned safely.',
    UPSTREAM_TIMEOUT: 'The target took too long to respond. Try again later.',
    INTERNAL_ERROR: 'SecureTrace could not complete this request. Please try again later.',
  };

  const PAGE_SIZE = 20;
  const API_SCAN_PAGE_SIZE = 100;
  const MAX_SCAN_OFFSET = 1_000_000;
  const MAX_FINDING_REQUESTS = 4;
  const SCAN_STATUSES = new Set(['pending', 'running', 'completed', 'failed']);
  const FINDING_STATUSES = new Set(['open', 'in_progress', 'fixed', 'verified']);
  const SEVERITIES = new Set(['critical', 'high', 'medium', 'low', 'info']);
  const PAGE_IDS = ['overview', 'new-scan', 'scan-history', 'scan-details'];
  let selectedScanRequest = 0;
  let dashboardScans = [];
  let dashboardHistoryLoaded = false;
  let dashboardStatisticsLoaded = false;
  let dashboardDataRevision = 0;
  let dashboardRefreshRequest = 0;
  let currentHistoryOffset = 0;
  let activeFindingsRequests = 0;
  const findingsRequestQueue = [];
  const scanDetailsCache = new Map();
  const scanFindingsCache = new Map();
  const scanFindingsData = new Map();
  const scansCreatedDuringLoad = new Map();

  /**
   * Send a same-origin request to the SecureTrace API and return its JSON data.
   */
  async function apiRequest(path, options = {}) {
    if (typeof path !== 'string' || !path.startsWith('/api/') || path.startsWith('//')) {
      throw new Error('API requests must use a relative SecureTrace API path.');
    }

    let response;

    try {
      response = await fetch(path, {
        ...options,
        headers: {
          Accept: 'application/json',
          ...(options.headers || {}),
        },
        credentials: 'same-origin',
      });
    } catch (error) {
      // Avoid forwarding low-level browser or network details to the page.
      throw new Error('SecureTrace could not connect to the server. Please try again.');
    }

    let responseData = null;
    const contentType = response.headers.get('content-type') || '';

    if (contentType.toLowerCase().includes('application/json')) {
      try {
        responseData = await response.json();
      } catch (error) {
        throw new Error('The server returned an unreadable response. Please try again.');
      }
    } else if (response.status !== 204) {
      throw new Error('The server returned an unexpected response. Please try again.');
    }

    if (!response.ok) {
      const responseCode = responseData && responseData.error && responseData.error.code;
      const safeMessage = API_ERROR_MESSAGES[responseCode]
        || HTTP_ERROR_MESSAGES[response.status]
        || 'SecureTrace could not complete the request. Please try again.';
      const requestError = new Error(safeMessage);
      requestError.status = response.status;
      requestError.code = typeof responseCode === 'string' ? responseCode : undefined;
      const scanId = responseData && responseData.error && responseData.error.scan_id;
      if (Number.isSafeInteger(scanId) && scanId > 0) {
        requestError.scanId = scanId;
      }
      throw requestError;
    }

    return responseData;
  }

  function updateCurrentNavigation() {
    const navigationLinks = document.querySelectorAll('.sidebar nav a[href^="#"]');
    const requestedPage = (window.location.hash || '#overview').slice(1);
    const currentPage = PAGE_IDS.includes(requestedPage) ? requestedPage : 'overview';
    if (window.location.hash && requestedPage !== currentPage) {
      window.location.hash = '#overview';
    }
    const selectedHash = `#${currentPage}`;

    navigationLinks.forEach((link) => {
      if (link.hash === selectedHash) {
        link.setAttribute('aria-current', 'page');
      } else {
        link.removeAttribute('aria-current');
      }
    });

    PAGE_IDS.forEach((pageId) => {
      const page = getElement(pageId);
      if (page) page.hidden = pageId !== currentPage;
    });
  }

  function getElement(id) {
    return document.getElementById(id);
  }

  function getSafeErrorMessage(error, fallback) {
    if (error && typeof error.code === 'string' && API_ERROR_MESSAGES[error.code]) {
      return API_ERROR_MESSAGES[error.code];
    }
    if (error && Number.isInteger(error.status) && HTTP_ERROR_MESSAGES[error.status]) {
      return HTTP_ERROR_MESSAGES[error.status];
    }
    return fallback;
  }

  function createCell(value) {
    const cell = document.createElement('td');
    cell.textContent = value;
    return cell;
  }

  function createStatusCell(status) {
    const cell = document.createElement('td');
    const badge = document.createElement('span');
    badge.textContent = typeof status === 'string' ? status : 'Unknown';
    const safeStatus = SCAN_STATUSES.has(status) ? status : 'unknown';
    badge.className = `status-badge status-${safeStatus}`;
    cell.append(badge);
    return cell;
  }

  function formatCreatedAt(value) {
    if (typeof value !== 'string') return 'Unknown';

    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return value;

    return new Intl.DateTimeFormat(undefined, {
      dateStyle: 'medium',
      timeStyle: 'short',
    }).format(date);
  }

  function makeHistoryMessageRow(message) {
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = 5;
    cell.textContent = message;
    row.append(cell);
    return row;
  }

  function renderScanHistory(scans) {
    const tableBody = getElement('scan-history-rows');
    tableBody.replaceChildren();

    if (scans.length === 0) {
      tableBody.append(makeHistoryMessageRow('No scans have been saved yet.'));
      return;
    }

    scans.forEach((scan) => {
      const row = document.createElement('tr');
      const actionCell = document.createElement('td');
      const viewButton = document.createElement('button');
      viewButton.type = 'button';
      viewButton.textContent = 'View Details';

      if (Number.isSafeInteger(scan.id) && scan.id > 0) {
        viewButton.dataset.scanId = String(scan.id);
        viewButton.setAttribute('aria-label', `View details for scan ${scan.id}`);
      } else {
        viewButton.disabled = true;
        viewButton.textContent = 'Unavailable';
      }

      actionCell.append(viewButton);
      row.append(
        createCell(String(scan.id)),
        createCell(typeof scan.target === 'string' ? scan.target : 'Unknown'),
        createStatusCell(scan.status),
        createCell(formatCreatedAt(scan.created_at)),
        actionCell,
      );
      tableBody.append(row);
    });
  }

  function addMetadataItem(label, value) {
    const term = document.createElement('dt');
    term.textContent = label;
    const description = document.createElement('dd');
    description.textContent = value;
    getElement('scan-metadata').append(term, description);
  }

  function renderScanMetadata(scan) {
    const metadata = getElement('scan-metadata');
    metadata.replaceChildren();
    addMetadataItem('Scan ID', String(scan.id));
    addMetadataItem('Target URL', typeof scan.target === 'string' ? scan.target : 'Unknown');
    addMetadataItem('Status', typeof scan.status === 'string' ? scan.status : 'Unknown');
    addMetadataItem('Creation date', formatCreatedAt(scan.created_at));
    addMetadataItem(
      'Completion date',
      scan.completed_at === null || scan.completed_at === undefined
        ? 'Not completed'
        : formatCreatedAt(scan.completed_at),
    );
  }

  function appendFindingField(container, label, value) {
    const field = document.createElement('div');
    const fieldLabel = document.createElement('strong');
    const fieldValue = document.createElement('p');
    const fieldClass = label.toLowerCase().replace(/[^a-z]+/g, '-').replace(/^-|-$/g, '');
    field.className = `finding-field finding-field-${fieldClass}`;
    fieldLabel.textContent = `${label}: `;
    fieldValue.textContent = typeof value === 'string' && value.length > 0 ? value : 'Not provided';
    field.append(fieldLabel, fieldValue);
    container.append(field);
  }

  function renderFindings(findings) {
    const list = getElement('scan-findings');
    const emptyMessage = getElement('findings-empty');
    list.replaceChildren();

    if (findings.length === 0) {
      emptyMessage.textContent = 'No security findings were recorded for this scan.';
      emptyMessage.hidden = false;
      return;
    }

    findings.forEach((finding) => {
      const item = document.createElement('li');
      const header = document.createElement('header');
      const title = document.createElement('h4');
      const badges = document.createElement('div');
      const severityBadge = document.createElement('span');
      const statusBadge = document.createElement('span');
      const ruleBadge = document.createElement('span');
      const safeSeverity = SEVERITIES.has(finding.severity) ? finding.severity : 'unknown';
      const safeStatus = FINDING_STATUSES.has(finding.status) ? finding.status : 'unknown';

      item.className = `finding-card finding-card-${safeSeverity}`;
      title.textContent = typeof finding.title === 'string' ? finding.title : 'Untitled finding';
      header.className = 'finding-card-header';
      badges.className = 'finding-card-badges';
      severityBadge.className = `severity-badge severity-${safeSeverity}`;
      severityBadge.textContent = safeSeverity === 'unknown'
        ? 'Unknown severity'
        : `${safeSeverity[0].toUpperCase()}${safeSeverity.slice(1)}`;
      severityBadge.setAttribute('aria-label', `Severity: ${safeSeverity}`);
      statusBadge.className = `status-badge status-${safeStatus}`;
      statusBadge.textContent = safeStatus === 'unknown'
        ? 'Unknown status'
        : safeStatus.replace('_', ' ');
      statusBadge.setAttribute('aria-label', `Status: ${safeStatus}`);
      ruleBadge.className = 'finding-rule-badge';
      ruleBadge.textContent = typeof finding.rule_id === 'string' && finding.rule_id.length > 0
        ? finding.rule_id
        : 'Rule ID unavailable';
      ruleBadge.setAttribute('aria-label', `Rule ID: ${ruleBadge.textContent}`);
      badges.append(severityBadge, statusBadge, ruleBadge);
      header.append(title, badges);
      item.append(header);
      appendFindingField(item, 'Finding ID', finding.id === undefined ? '' : String(finding.id));
      appendFindingField(item, 'Scan ID', finding.scan_id === undefined ? '' : String(finding.scan_id));
      appendFindingField(item, 'Rule ID', finding.rule_id);
      appendFindingField(item, 'Description', finding.description);
      appendFindingField(item, 'Evidence', finding.evidence);
      appendFindingField(item, 'Recommendation', finding.recommendation);
      appendFindingField(item, 'Created', formatCreatedAt(finding.created_at));
      appendFindingField(item, 'Updated', formatCreatedAt(finding.updated_at));
      list.append(item);
    });

    emptyMessage.textContent = '';
    emptyMessage.hidden = true;
  }

  function getScanDetailsCached(scanId) {
    if (!scanDetailsCache.has(scanId)) {
      const request = window.secureTraceApi.request(`/api/scans/${scanId}`)
        .then((result) => {
          const scan = result && result.success && result.data && result.data.scan;
          if (!scan || scan.id !== scanId) {
            throw new Error('Scan details could not be loaded. Please try again.');
          }
          return scan;
        })
        .catch((error) => {
          scanDetailsCache.delete(scanId);
          throw error;
        });
      scanDetailsCache.set(scanId, request);
    }

    return scanDetailsCache.get(scanId);
  }

  async function requestFindingsWithLimit(scanId) {
    if (activeFindingsRequests >= MAX_FINDING_REQUESTS) {
      await new Promise((resolve) => findingsRequestQueue.push(resolve));
    } else {
      activeFindingsRequests += 1;
    }

    try {
      return await window.secureTraceApi.request(`/api/scans/${scanId}/findings`);
    } finally {
      const startNextRequest = findingsRequestQueue.shift();
      if (startNextRequest) {
        startNextRequest();
      } else {
        activeFindingsRequests -= 1;
      }
    }
  }

  function getScanFindingsCached(scanId) {
    if (!scanFindingsCache.has(scanId)) {
      const request = requestFindingsWithLimit(scanId)
        .then((result) => {
          const data = result && result.success && result.data;
          if (!data || data.scan_id !== scanId || !Array.isArray(data.findings)) {
            throw new Error('Security findings could not be loaded. Please try again.');
          }
          scanFindingsData.set(scanId, data.findings);
          return data.findings;
        })
        .catch((error) => {
          scanFindingsCache.delete(scanId);
          scanFindingsData.delete(scanId);
          throw error;
        });
      scanFindingsCache.set(scanId, request);
    }

    return scanFindingsCache.get(scanId);
  }

  function cacheCreatedScan(scan) {
    if (!Number.isSafeInteger(scan.id) || scan.id < 1) return;

    scanDetailsCache.set(scan.id, Promise.resolve(scan));
    if (Array.isArray(scan.findings)) {
      scanFindingsData.set(scan.id, scan.findings);
      scanFindingsCache.set(scan.id, Promise.resolve(scan.findings));
    }
  }

  async function loadScanDetails(scanId) {
    const requestNumber = ++selectedScanRequest;
    const detailsMessage = getElement('scan-details-empty');
    const findingsMessage = getElement('findings-empty');
    const reportButton = getElement('download-report-button');
    const reportMessage = getElement('report-download-state');

    reportButton.hidden = true;
    delete reportButton.dataset.scanId;
    reportMessage.hidden = true;
    reportMessage.textContent = '';
    getElement('scan-metadata').replaceChildren();
    getElement('scan-findings').replaceChildren();
    detailsMessage.textContent = 'Loading scan details…';
    detailsMessage.hidden = false;
    findingsMessage.textContent = 'Loading security findings…';
    findingsMessage.hidden = false;

    try {
      const [scan, findings] = await Promise.all([
        getScanDetailsCached(scanId),
        getScanFindingsCached(scanId),
      ]);

      if (requestNumber !== selectedScanRequest) return;

      if (!scan || scan.id !== scanId || !Array.isArray(findings)) {
        throw new Error('The selected scan response was incomplete.');
      }

      renderScanMetadata(scan);
      if (scan.status === 'completed') {
        reportButton.dataset.scanId = String(scanId);
        reportButton.hidden = false;
      }
      detailsMessage.textContent = '';
      detailsMessage.hidden = true;
      renderFindings(findings);
    } catch (error) {
      if (requestNumber !== selectedScanRequest) return;

      getElement('scan-metadata').replaceChildren();
      getElement('scan-findings').replaceChildren();
      detailsMessage.textContent = error && error.status === 404
        ? 'This scan could not be found. Refresh history and select it again.'
        : getSafeErrorMessage(error, 'Scan details could not be loaded. Please try again.');
      detailsMessage.hidden = false;
      findingsMessage.textContent = 'Security findings could not be loaded.';
      findingsMessage.hidden = false;
    }
  }

  async function downloadScanReport(scanId) {
    const state = getElement('report-download-state');
    const button = getElement('download-report-button');
    if (!Number.isSafeInteger(scanId) || scanId < 1 || button.dataset.scanId !== String(scanId)) return;

    button.disabled = true;
    state.className = '';
    state.textContent = 'Preparing PDF report…';
    state.hidden = false;

    let objectUrl;
    let link;
    try {
      const response = await fetch(`/api/scans/${scanId}/report.pdf`, {
        method: 'GET',
        credentials: 'same-origin',
        headers: { Accept: 'application/pdf' },
      });
      const contentType = response.headers.get('content-type') || '';
      if (!response.ok || !contentType.toLowerCase().includes('application/pdf')) {
        throw new Error('Report download failed. Please try again.');
      }

      const pdf = await response.blob();
      objectUrl = URL.createObjectURL(pdf);
      link = document.createElement('a');
      link.href = objectUrl;
      link.download = `securetrace-scan-${scanId}-report.pdf`;
      document.body.append(link);
      link.click();
      link.remove();
      state.textContent = 'PDF report downloaded.';
    } catch (error) {
      state.className = 'state-error';
      state.textContent = 'The PDF report could not be downloaded. Please try again.';
    } finally {
      if (link && link.parentElement) link.remove();
      if (objectUrl) URL.revokeObjectURL(objectUrl);
      button.disabled = false;
    }
  }

  function setScanCounters(value) {
    getElement('total-scans').textContent = value;
    getElement('completed-scans').textContent = value;
    getElement('failed-scans').textContent = value;
  }

  function setSeverityCounters(values) {
    const elementIds = {
      critical: 'critical-findings',
      high: 'high-findings',
      medium: 'medium-findings',
      low: 'low-findings',
      info: 'info-findings',
    };
    const counts = {};
    let complete = true;

    Object.entries(elementIds).forEach(([severity, elementId]) => {
      const rawCount = values[severity];
      const count = Number(rawCount);
      const isCount = (typeof rawCount === 'number' || /^\d+$/.test(String(rawCount)))
        && Number.isSafeInteger(count) && count >= 0;
      complete = complete && isCount;
      counts[severity] = isCount ? count : 0;
      getElement(elementId).textContent = String(rawCount);
    });

    const totalFindings = Object.values(counts).reduce((sum, count) => sum + count, 0);
    Object.keys(elementIds).forEach((severity) => {
      const percentage = complete && totalFindings > 0
        ? Math.round((counts[severity] / totalFindings) * 100)
        : 0;
      getElement(`${severity}-percentage`).textContent = complete ? `${percentage}%` : '—';
      getElement(`${severity}-severity-bar`).setAttribute('aria-valuenow', String(percentage));
      getElement(`${severity}-severity-bar`).setAttribute(
        'aria-valuetext',
        complete ? `${counts[severity]} findings (${percentage}%)` : 'Severity total unavailable',
      );
      getElement(`${severity}-severity-fill`).style.width = `${percentage}%`;
    });

    getElement('severity-empty-state').hidden = !complete || totalFindings !== 0;
  }

  function setScanState(element, state, message) {
    element.className = `scan-state state-${state}`;
    element.dataset.state = state;
    element.setAttribute('aria-busy', String(state === 'loading'));
    element.textContent = message;
  }

  function createStatisticsError() {
    return new Error('Dashboard statistics could not be loaded. Please try again.');
  }

  function getScanPageFromResponse(result) {
    const scans = result && result.success && result.data && result.data.scans;
    if (!Array.isArray(scans)) throw createStatisticsError();
    return scans;
  }

  function renderRecentScans(scans, errorMessage) {
    const tableBody = getElement('recent-scans');
    const emptyMessage = getElement('recent-scans-empty');
    tableBody.replaceChildren();

    if (errorMessage) {
      emptyMessage.textContent = errorMessage;
      emptyMessage.hidden = false;
      return;
    }

    const recentScans = [...scans]
      .sort((left, right) => {
        const leftTime = Date.parse(left.created_at) || 0;
        const rightTime = Date.parse(right.created_at) || 0;
        return rightTime - leftTime;
      })
      .slice(0, 5);

    if (recentScans.length === 0) {
      emptyMessage.textContent = 'No scans have been saved yet.';
      emptyMessage.hidden = false;
      return;
    }

    recentScans.forEach((scan) => {
      const row = document.createElement('tr');
      const button = document.createElement('button');

      button.type = 'button';
      button.textContent = 'View Details';
      if (Number.isSafeInteger(scan.id) && scan.id > 0) {
        button.dataset.scanId = String(scan.id);
        button.setAttribute('aria-label', `View details for scan ${scan.id}`);
      } else {
        button.disabled = true;
        button.textContent = 'Unavailable';
      }

      const actionCell = document.createElement('td');
      actionCell.append(button);
      row.append(
        createCell(String(scan.id)),
        createCell(typeof scan.target === 'string' ? scan.target : 'Unknown'),
        createCell(formatCreatedAt(scan.created_at)),
        createStatusCell(scan.status),
        actionCell,
      );
      tableBody.append(row);
    });

    emptyMessage.textContent = '';
    emptyMessage.hidden = true;
  }

  function renderScanHistoryPage(offset = 0) {
    const lastOffset = Math.max(0, Math.floor((dashboardScans.length - 1) / PAGE_SIZE) * PAGE_SIZE);
    currentHistoryOffset = Math.min(Math.max(0, offset), lastOffset);
    const pageScans = dashboardScans.slice(currentHistoryOffset, currentHistoryOffset + PAGE_SIZE);
    renderScanHistory(pageScans);
    getElement('page-status').textContent = `Page ${Math.floor(currentHistoryOffset / PAGE_SIZE) + 1}`;
    getElement('previous-page').disabled = currentHistoryOffset === 0;
    getElement('next-page').disabled = currentHistoryOffset + PAGE_SIZE >= dashboardScans.length;
  }

  function countScanStatuses(scans) {
    return {
      total: scans.length,
      completed: scans.filter((scan) => scan.status === 'completed').length,
      failed: scans.filter((scan) => scan.status === 'failed').length,
    };
  }

  function addScanFindingSeverities(counts, findings) {
    findings.forEach((finding) => {
      if (Object.hasOwn(counts, finding.severity)) {
        counts[finding.severity] += 1;
      }
    });
  }

  async function retrieveSeverityCounts(scans) {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    let nextScanIndex = 0;
    let failedRequests = 0;

    async function worker() {
      while (true) {
        const scanIndex = nextScanIndex;
        nextScanIndex += 1;
        if (scanIndex >= scans.length) return;

        const scan = scans[scanIndex];
        try {
          const findings = await getScanFindingsCached(scan.id);
          addScanFindingSeverities(counts, findings);
        } catch (error) {
          failedRequests += 1;
        }
      }
    }

    const workerCount = Math.min(MAX_FINDING_REQUESTS, scans.length);
    await Promise.all(Array.from({ length: workerCount }, () => worker()));
    return { counts, failedRequests };
  }

  function mergeCreatedScans(scans) {
    const scansById = new Map(scans.map((scan) => [scan.id, scan]));
    scansCreatedDuringLoad.forEach((scan) => scansById.set(scan.id, scan));
    return Array.from(scansById.values()).sort((left, right) => {
      const leftTime = Date.parse(left.created_at) || 0;
      const rightTime = Date.parse(right.created_at) || 0;
      return rightTime - leftTime || right.id - left.id;
    });
  }

  function updateDashboardForCreatedScan(scan) {
    cacheCreatedScan(scan);
    dashboardDataRevision += 1;

    if (!dashboardHistoryLoaded) {
      scansCreatedDuringLoad.set(scan.id, scan);
      return;
    }

    dashboardScans = mergeCreatedScans([...dashboardScans.filter((item) => item.id !== scan.id), scan]);
    renderScanHistoryPage(0);
    const statusCounts = countScanStatuses(dashboardScans);
    getElement('total-scans').textContent = String(statusCounts.total);
    getElement('completed-scans').textContent = String(statusCounts.completed);
    getElement('failed-scans').textContent = String(statusCounts.failed);
    renderRecentScans(dashboardScans);

    if (dashboardStatisticsLoaded) {
      const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
      const allFindingsAvailable = dashboardScans.every((item) => {
        const findings = scanFindingsData.get(item.id);
        if (!Array.isArray(findings)) return false;
        addScanFindingSeverities(counts, findings);
        return true;
      });

      if (allFindingsAvailable) {
        setSeverityCounters(Object.fromEntries(
          Object.entries(counts).map(([severity, count]) => [severity, String(count)]),
        ));
      } else {
        dashboardStatisticsLoaded = false;
        setSeverityCounters({ critical: '—', high: '—', medium: '—', low: '—', info: '—' });
        getElement('dashboard-stats-state').textContent = 'Severity totals are unavailable until all findings can be loaded.';
      }
    }
  }

  async function loadDashboardStatistics() {
    const refreshRequest = ++dashboardRefreshRequest;
    setScanCounters('—');
    setSeverityCounters({ critical: '—', high: '—', medium: '—', low: '—', info: '—' });
    getElement('dashboard-stats-state').textContent = 'Loading scan history…';
    getElement('scan-history-rows').replaceChildren(makeHistoryMessageRow('Loading scan history…'));
    getElement('previous-page').disabled = true;
    getElement('next-page').disabled = true;
    getElement('page-status').textContent = 'Loading…';
    getElement('recent-scans-empty').textContent = 'Loading recent scan activity…';
    getElement('recent-scans-empty').hidden = false;

    try {
      const scans = [];
      let offset = 0;
      let page;

      do {
        if (offset > MAX_SCAN_OFFSET) throw createStatisticsError();

        const result = await window.secureTraceApi.request(
          `/api/scans?limit=${API_SCAN_PAGE_SIZE}&offset=${offset}`,
        );
        page = getScanPageFromResponse(result);
        scans.push(...page);
        offset += page.length;
      } while (page.length === API_SCAN_PAGE_SIZE);

      if (refreshRequest !== dashboardRefreshRequest) return;

      dashboardScans = mergeCreatedScans(scans);
      dashboardHistoryLoaded = true;
      renderScanHistoryPage(0);
      renderRecentScans(dashboardScans);

      const statusCounts = countScanStatuses(dashboardScans);
      getElement('total-scans').textContent = String(statusCounts.total);
      getElement('completed-scans').textContent = String(statusCounts.completed);
      getElement('failed-scans').textContent = String(statusCounts.failed);

      if (dashboardScans.length === 0) {
        setSeverityCounters({ critical: '0', high: '0', medium: '0', low: '0', info: '0' });
        getElement('dashboard-stats-state').textContent = 'No scans have been saved yet.';
        dashboardStatisticsLoaded = true;
        return;
      }

      getElement('dashboard-stats-state').textContent = 'Loading finding severity totals…';
      let severityResult;
      let revision;
      do {
        revision = dashboardDataRevision;
        severityResult = await retrieveSeverityCounts(dashboardScans);
      } while (revision !== dashboardDataRevision);

      if (refreshRequest !== dashboardRefreshRequest) return;

      if (severityResult.failedRequests > 0) {
        // Keep all severity values unavailable rather than showing partial totals.
        setSeverityCounters({ critical: '—', high: '—', medium: '—', low: '—', info: '—' });
        getElement('dashboard-stats-state').textContent = 'Scan counts are available, but severity totals could not be calculated completely.';
      } else {
        setSeverityCounters(Object.fromEntries(
          Object.entries(severityResult.counts).map(([severity, count]) => [severity, String(count)]),
        ));
        getElement('dashboard-stats-state').textContent = 'Statistics include all scans in history.';
      }

      dashboardStatisticsLoaded = severityResult.failedRequests === 0;
    } catch (error) {
      if (refreshRequest !== dashboardRefreshRequest) return;

      dashboardHistoryLoaded = false;
      dashboardStatisticsLoaded = false;
      setScanCounters('—');
      setSeverityCounters({ critical: '—', high: '—', medium: '—', low: '—', info: '—' });
      setHistoryError(getSafeErrorMessage(error, 'Scan history could not be loaded. Please try again.'));
      getElement('dashboard-stats-state').textContent = getSafeErrorMessage(
        error,
        'Dashboard statistics could not be loaded. Please try again.',
      );
      getElement('previous-page').disabled = true;
      getElement('next-page').disabled = true;
      getElement('page-status').textContent = '—';
      renderRecentScans([], 'Recent scan activity could not be loaded. Please try again.');
    }
  }

  function setupScanDetailsSelection() {
    function handleDetailsButton(event) {
      const container = event.currentTarget;
      const button = event.target.closest('button[data-scan-id]');
      if (!button || !container.contains(button)) return;

      const scanIdText = button.dataset.scanId;
      if (typeof scanIdText !== 'string' || !/^[1-9]\d*$/.test(scanIdText)) return;
      const scanId = Number(scanIdText);
      if (!Number.isSafeInteger(scanId)) return;

      if (window.location.hash !== '#scan-details') {
        window.location.hash = '#scan-details';
      }
      updateCurrentNavigation();
      loadScanDetails(scanId);
    }

    getElement('scan-history-rows').addEventListener('click', handleDetailsButton);
    getElement('recent-scans').addEventListener('click', handleDetailsButton);
    getElement('download-report-button').addEventListener('click', (event) => {
      const scanId = Number(event.currentTarget.dataset.scanId);
      downloadScanReport(scanId);
    });
  }

  function setHistoryError(message) {
    getElement('scan-history-rows').replaceChildren(makeHistoryMessageRow(message));
  }

  function loadScanHistory(offset = 0) {
    if (!dashboardHistoryLoaded) return;
    renderScanHistoryPage(offset);
  }

  function setupScanSubmission() {
    const form = getElement('scan-form');
    const submitButton = getElement('start-scan-button');
    const targetInput = getElement('target-url');
    const authorizationCheckbox = getElement('authorization-confirmation');
    const scanState = getElement('scan-state');
    let isSubmitting = false;

    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (isSubmitting) return;

      if (!form.reportValidity()) return;
      if (!authorizationCheckbox.checked) return;

      isSubmitting = true;
      submitButton.disabled = true;
      setScanState(scanState, 'loading', 'Scan is running. This may take a short time…');

      try {
        const result = await window.secureTraceApi.request('/api/scans', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            target: targetInput.value.trim(),
            authorized: authorizationCheckbox.checked,
          }),
        });

        const scan = result && result.success && result.data && result.data.scan;
        if (!scan || scan.status !== 'completed') {
          throw new Error('The scan could not be confirmed as completed. Please check scan history.');
        }

        const scanLabel = Number.isSafeInteger(scan.id) ? ` Scan #${scan.id} was saved.` : ' The scan was saved.';
        setScanState(scanState, 'success', `Scan completed successfully.${scanLabel}`);
        updateDashboardForCreatedScan(scan);
      } catch (error) {
        const safeMessage = getSafeErrorMessage(error, 'SecureTrace could not complete the scan. Please try again.');
        if (Number.isSafeInteger(error && error.scanId) && error.scanId > 0) {
          setScanState(scanState, 'error', `Scan #${error.scanId} failed and was saved. ${safeMessage}`);
          await loadDashboardStatistics();
        } else {
          setScanState(scanState, 'error', safeMessage);
        }
      } finally {
        isSubmitting = false;
        submitButton.disabled = false;
      }
    });
  }

  function setupPagination() {
    getElement('previous-page').addEventListener('click', () => {
      const currentPage = Number(getElement('page-status').textContent.match(/\d+/)?.[0] || 1);
      const previousOffset = Math.max(0, (currentPage - 2) * PAGE_SIZE);
      loadScanHistory(previousOffset);
    });

    getElement('next-page').addEventListener('click', () => {
      const currentPage = Number(getElement('page-status').textContent.match(/\d+/)?.[0] || 1);
      loadScanHistory(currentPage * PAGE_SIZE);
    });
  }

  // Keep the sidebar's accessible current-page marker in sync with native links.
  window.addEventListener('hashchange', updateCurrentNavigation);
  updateCurrentNavigation();

  // Expose the helper before startup requests use it.
  window.secureTraceApi = Object.freeze({ request: apiRequest });

  setupScanSubmission();
  setupPagination();
  setupScanDetailsSelection();
  loadDashboardStatistics();
})();
