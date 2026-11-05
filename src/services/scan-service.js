const { ScannerError } = require('../scanner/errors');
const { scan: defaultScanner } = require('../scanner/scanner');

class ScanServiceError extends Error {
  constructor(code, message, { scanId, cause, statusUpdateCause } = {}) {
    super(message, cause ? { cause } : undefined);
    this.name = 'ScanServiceError';
    this.code = code;
    this.scanId = scanId;
    if (statusUpdateCause) {
      this.statusUpdateCause = statusUpdateCause;
    }
  }
}

function getStoredTargetOrigin(target) {
  let url;
  try {
    url = new URL(target);
  } catch (error) {
    throw new ScanServiceError('INVALID_TARGET', 'The scan target must be a valid HTTP or HTTPS URL.', { cause: error });
  }

  if (!['http:', 'https:'].includes(url.protocol) || url.origin === 'null') {
    throw new ScanServiceError('INVALID_TARGET', 'The scan target must be a valid HTTP or HTTPS URL.');
  }

  // URL.origin deliberately omits credentials, paths, query parameters, and fragments.
  return url.origin;
}

function createScanService({ repositories, scanner = defaultScanner } = {}) {
  if (!repositories) {
    throw new TypeError('A repositories object is required.');
  }

  async function markFailedAfterError(scanId, code, message, originalError) {
    try {
      repositories.markScanFailed(scanId);
    } catch (statusUpdateError) {
      throw new ScanServiceError(
        `${code}_AND_STATUS_UPDATE_FAILED`,
        `${message} The failure status also could not be saved for scan ${scanId}.`,
        { scanId, cause: originalError, statusUpdateCause: statusUpdateError },
      );
    }

    throw new ScanServiceError(code, `${message} Scan ${scanId} was marked failed.`, {
      scanId,
      cause: originalError,
    });
  }

  async function runScan({ target, authorized = false } = {}) {
    const storedTarget = getStoredTargetOrigin(target);
    let scanRecord;
    try {
      scanRecord = repositories.createScan({
        target: storedTarget,
        scanType: 'website',
        status: 'pending',
      });
    } catch (error) {
      throw new ScanServiceError(
        'SCAN_CREATION_FAILED',
        'The scan record could not be created in the database.',
        { cause: error },
      );
    }

    try {
      repositories.markScanRunning(scanRecord.id);
    } catch (error) {
      throw new ScanServiceError(
        'SCAN_STATUS_UPDATE_FAILED',
        `Scan ${scanRecord.id} could not be started in the database.`,
        { scanId: scanRecord.id, cause: error },
      );
    }

    let scanResult;
    try {
      // Pass the caller's original value so the scanner performs its full validation.
      scanResult = await scanner(target, { authorized });
    } catch (error) {
      const message = error instanceof ScannerError
        ? 'Target validation or scanning failed.'
        : 'The scanner could not complete the scan.';
      return markFailedAfterError(scanRecord.id, 'SCAN_FAILED', message, error);
    }

    if (!scanResult || !Array.isArray(scanResult.findings)) {
      return markFailedAfterError(
        scanRecord.id,
        'SCAN_FAILED',
        'The scanner returned an invalid result.',
        new Error('Scanner result must contain a findings array.'),
      );
    }

    try {
      // This repository operation inserts every finding and completes the scan atomically.
      repositories.saveFindingsAndCompleteScan(scanRecord.id, scanResult.findings);
    } catch (error) {
      return markFailedAfterError(
        scanRecord.id,
        'FINDINGS_PERSISTENCE_FAILED',
        'The scan findings could not be saved.',
        error,
      );
    }

    try {
      return getScanResults(scanRecord.id);
    } catch (error) {
      throw new ScanServiceError(
        'RESULT_RETRIEVAL_FAILED',
        `Scan ${scanRecord.id} was saved, but its persisted results could not be retrieved.`,
        { scanId: scanRecord.id, cause: error },
      );
    }
  }

  function getScanResults(scanId) {
    const scanRecord = repositories.retrieveScanById(scanId);
    if (!scanRecord) {
      return null;
    }

    return {
      ...scanRecord,
      findings: repositories.retrieveFindingsForScan(scanId),
    };
  }

  return { runScan, getScanResults };
}

module.exports = { createScanService, ScanServiceError };
