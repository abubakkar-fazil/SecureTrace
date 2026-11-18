const { performance } = require('node:perf_hooks');
const { ScannerError } = require('./errors');
const { validateTarget, DEFAULT_DNS_TIMEOUT_MS } = require('./target-validator');
const { retrieveResponse } = require('./http-client');
const { analyzeResponse } = require('./analyzer');

const DEFAULT_SCAN_DEADLINE_MS = 10_000;
const SCAN_TIMEOUT_MESSAGE = 'The scan exceeded its overall time limit.';

function withDeadline(operation, deadlineAt) {
  const remainingMs = deadlineAt - performance.now();
  if (remainingMs <= 0) {
    return Promise.reject(new ScannerError('REQUEST_TIMEOUT', SCAN_TIMEOUT_MESSAGE));
  }

  let timer;
  const operationPromise = Promise.resolve().then(operation);
  const timeoutPromise = new Promise((resolve, reject) => {
    timer = setTimeout(() => reject(new ScannerError('REQUEST_TIMEOUT', SCAN_TIMEOUT_MESSAGE)), remainingMs);
  });

  return Promise.race([operationPromise, timeoutPromise]).finally(() => clearTimeout(timer));
}

function createScanner({
  validator = validateTarget,
  httpClient = retrieveResponse,
  analyzer = analyzeResponse,
  validationOptions = {},
  scanDeadlineMs = DEFAULT_SCAN_DEADLINE_MS,
} = {}) {
  if (!Number.isFinite(scanDeadlineMs) || scanDeadlineMs <= 0) {
    throw new TypeError('The scan deadline must be a positive number of milliseconds.');
  }

  return async function scan(target, { authorized = false } = {}) {
    const deadlineAt = performance.now() + scanDeadlineMs;

    try {
      const validatedTarget = await withDeadline(() => validator(target, {
        ...validationOptions,
        authorized,
        timeoutMs: Math.min(DEFAULT_DNS_TIMEOUT_MS, deadlineAt - performance.now()),
      }), deadlineAt);

      const requestTimeoutMs = deadlineAt - performance.now();
      const response = await withDeadline(
        () => httpClient(validatedTarget, { timeoutMs: requestTimeoutMs }),
        deadlineAt,
      );

      const findings = await withDeadline(() => analyzer(validatedTarget, response), deadlineAt);

      return {
        target: validatedTarget.url.origin,
        scanned_at: new Date().toISOString(),
        http_status: response.statusCode,
        findings,
        summary: { finding_count: findings.length },
      };
    } catch (error) {
      if (error instanceof ScannerError) {
        throw error;
      }
      throw new ScannerError('SCAN_FAILED', 'The scan could not be completed safely.', { cause: error });
    }
  };
}

const scan = createScanner();

module.exports = { createScanner, scan, DEFAULT_SCAN_DEADLINE_MS };
