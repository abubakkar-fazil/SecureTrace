const express = require('express');
const { ScanServiceError } = require('../services/scan-service');
const { createScanLimiter } = require('../middleware/scan-limiter');
const { createPdfReport } = require('../reports/pdf-report');

const DEFAULT_LIMIT = 20;
const MAX_LIMIT = 100;
const MAX_OFFSET = 1_000_000;

class ApiError extends Error {
  constructor(status, code, message, { scanId } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.scanId = scanId;
  }
}

function success(response, data, status = 200) {
  return response.status(status).json({ success: true, data });
}

function failure(response, status, code, message, scanId) {
  const error = { code, message };
  if (Number.isSafeInteger(scanId) && scanId > 0) {
    error.scan_id = scanId;
  }
  return response.status(status).json({ success: false, error });
}

function serializeFinding(finding) {
  return {
    id: finding.id,
    scan_id: finding.scan_id,
    rule_id: finding.rule_id,
    title: finding.title,
    description: finding.description,
    severity: finding.severity,
    evidence: finding.evidence,
    recommendation: finding.recommendation,
    status: finding.status,
    created_at: finding.created_at,
    updated_at: finding.updated_at,
  };
}

function serializeScan(scan, { includeFindings = false } = {}) {
  const result = {
    id: scan.id,
    target: scan.target,
    scan_type: scan.scan_type,
    status: scan.status,
    created_at: scan.created_at,
    completed_at: scan.completed_at,
  };
  if (includeFindings) {
    result.findings = scan.findings.map(serializeFinding);
  }
  return result;
}

function parseIntegerParameter(value, { name, defaultValue, minimum, maximum }) {
  if (value === undefined) return defaultValue;
  if (typeof value !== 'string' || !/^(0|[1-9]\d*)$/.test(value)) {
    throw new ApiError(400, 'INVALID_PAGINATION', `${name} must be a single non-negative integer.`);
  }

  const number = Number(value);
  if (!Number.isSafeInteger(number) || number < minimum || number > maximum) {
    throw new ApiError(400, 'INVALID_PAGINATION', `${name} is outside the allowed range.`);
  }
  return number;
}

function validateScanId(value) {
  if (typeof value !== 'string' || !/^[1-9]\d*$/.test(value)) {
    throw new ApiError(400, 'INVALID_SCAN_ID', 'The scan ID must be a positive integer.');
  }

  const scanId = Number(value);
  if (!Number.isSafeInteger(scanId)) {
    throw new ApiError(400, 'INVALID_SCAN_ID', 'The scan ID must be a positive integer.');
  }
  return scanId;
}

function validateCreateScanBody(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new ApiError(400, 'INVALID_REQUEST_BODY', 'A JSON object with target and authorized fields is required.');
  }

  const unexpectedFields = Object.keys(body).filter((key) => !['target', 'authorized'].includes(key));
  if (unexpectedFields.length > 0) {
    throw new ApiError(400, 'UNEXPECTED_FIELDS', 'The request contains unsupported fields.');
  }
  if (typeof body.target !== 'string' || body.target.trim().length === 0) {
    throw new ApiError(400, 'INVALID_TARGET', 'Target must be a non-empty string.');
  }
  if (body.authorized !== true) {
    throw new ApiError(400, 'AUTHORIZATION_REQUIRED', 'Set authorized to true to confirm permission to scan this target.');
  }
}

function createScanRouter({ scanService, repositories, scanLimiter = createScanLimiter() } = {}) {
  if (!scanService || !repositories) {
    throw new TypeError('The scan service and repositories are required.');
  }

  const router = express.Router();

  router.get('/:scanId/report.pdf', async (request, response, next) => {
    try {
      const scanId = validateScanId(request.params.scanId);
      const scan = scanService.getScanResults(scanId);
      if (!scan) {
        throw new ApiError(404, 'SCAN_NOT_FOUND', 'The requested scan was not found.');
      }
      if (scan.status !== 'completed') {
        throw new ApiError(409, 'SCAN_NOT_COMPLETED', 'A report is available only for completed scans.');
      }

      const pdf = await createPdfReport(scan);
      response.status(200);
      response.type('application/pdf');
      response.set('Content-Disposition', `attachment; filename="securetrace-scan-${scanId}-report.pdf"`);
      return response.send(pdf);
    } catch (error) {
      return next(error);
    }
  });

  router.post('/', async (request, response, next) => {
    let scanPermit;
    try {
      validateCreateScanBody(request.body);

      scanPermit = scanLimiter.acquire(request.socket.remoteAddress);
      if (!scanPermit.allowed) {
        const isRateLimit = scanPermit.reason === 'rate_limit';
        response.set('Retry-After', String(scanPermit.retryAfterSeconds));
        return failure(
          response,
          429,
          isRateLimit ? 'SCAN_RATE_LIMITED' : 'SCAN_CAPACITY_REACHED',
          isRateLimit
            ? 'The scan request limit was reached. Please wait before trying again.'
            : 'SecureTrace is handling its maximum number of scans. Please try again shortly.',
        );
      }

      // This boolean is the caller's authorization attestation, not authentication.
      const scan = await scanService.runScan({
        target: request.body.target,
        authorized: request.body.authorized,
      });

      if (!scan || scan.status !== 'completed' || !Number.isSafeInteger(scan.id) || !Array.isArray(scan.findings)) {
        throw new ApiError(502, 'SCAN_NOT_COMPLETED', 'The scan did not complete successfully.', {
          scanId: scan && scan.id,
        });
      }

      return success(response, { scan: serializeScan(scan, { includeFindings: true }) }, 201);
    } catch (error) {
      return next(error);
    } finally {
      if (scanPermit && scanPermit.allowed) {
        scanPermit.release();
      }
    }
  });

  router.get('/', (request, response, next) => {
    try {
      const limit = parseIntegerParameter(request.query.limit, {
        name: 'limit', defaultValue: DEFAULT_LIMIT, minimum: 1, maximum: MAX_LIMIT,
      });
      const offset = parseIntegerParameter(request.query.offset, {
        name: 'offset', defaultValue: 0, minimum: 0, maximum: MAX_OFFSET,
      });

      const scans = repositories.retrieveScans({ limit, offset }).map((scan) => serializeScan(scan));
      return success(response, { scans, pagination: { limit, offset } });
    } catch (error) {
      return next(error);
    }
  });

  router.get('/:scanId/findings', (request, response, next) => {
    try {
      const scanId = validateScanId(request.params.scanId);
      const scan = scanService.getScanResults(scanId);
      if (!scan) {
        throw new ApiError(404, 'SCAN_NOT_FOUND', 'The requested scan was not found.');
      }

      return success(response, {
        scan_id: scanId,
        findings: scan.findings.map(serializeFinding),
      });
    } catch (error) {
      return next(error);
    }
  });

  router.get('/:scanId', (request, response, next) => {
    try {
      const scanId = validateScanId(request.params.scanId);
      const scan = scanService.getScanResults(scanId);
      if (!scan) {
        throw new ApiError(404, 'SCAN_NOT_FOUND', 'The requested scan was not found.');
      }

      return success(response, { scan: serializeScan(scan, { includeFindings: true }) });
    } catch (error) {
      return next(error);
    }
  });

  return router;
}

function createApiErrorHandler() {
  return (error, request, response, next) => {
    if (response.headersSent) return next(error);

    if (error instanceof ApiError) {
      return failure(response, error.status, error.code, error.message, error.scanId);
    }

    if (error && error.type === 'entity.too.large') {
      return failure(response, 413, 'PAYLOAD_TOO_LARGE', 'The JSON request body is too large.');
    }
    if (error && error.type === 'entity.parse.failed') {
      return failure(response, 400, 'MALFORMED_JSON', 'The request body must contain valid JSON.');
    }

    if (error instanceof ScanServiceError || (error && typeof error.code === 'string' && error.scanId)) {
      const causeCode = error.cause && error.cause.code;
      const validationErrors = new Set([
        'AUTHORIZATION_REQUIRED', 'INVALID_TARGET', 'UNSAFE_TARGET',
        'UNSUPPORTED_PORT', 'DNS_RESOLUTION_FAILED',
      ]);

      if (error.code.endsWith('_AND_STATUS_UPDATE_FAILED')) {
        return failure(response, 500, 'INTERNAL_ERROR', 'The scan failed and its status could not be saved.', error.scanId);
      }
      if (error.code === 'INVALID_TARGET') {
        return failure(response, 400, 'INVALID_TARGET', 'The target is invalid or not allowed.', error.scanId);
      }
      if (validationErrors.has(causeCode)) {
        return failure(response, 400, causeCode, 'The target is invalid or not allowed.', error.scanId);
      }
      if (causeCode === 'REQUEST_TIMEOUT') {
        return failure(response, 504, 'UPSTREAM_TIMEOUT', 'The target did not respond in time.', error.scanId);
      }
      if (error.code === 'SCAN_FAILED' || causeCode === 'NETWORK_ERROR'
        || causeCode === 'REDIRECT_REJECTED' || causeCode === 'RESPONSE_TOO_LARGE') {
        return failure(response, 502, 'UPSTREAM_SCAN_FAILED', 'The target could not be scanned successfully.', error.scanId);
      }
      return failure(response, 500, 'INTERNAL_ERROR', 'The request could not be completed.', error.scanId);
    }

    return failure(response, 500, 'INTERNAL_ERROR', 'The request could not be completed.');
  };
}

module.exports = {
  createScanRouter,
  createApiErrorHandler,
  ApiError,
  MAX_LIMIT,
  MAX_OFFSET,
};
