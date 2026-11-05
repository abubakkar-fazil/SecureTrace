const { ScannerError } = require('./errors');
const { validateTarget } = require('./target-validator');
const { retrieveResponse } = require('./http-client');
const { analyzeResponse } = require('./analyzer');

function createScanner({
  validator = validateTarget,
  httpClient = retrieveResponse,
  analyzer = analyzeResponse,
  validationOptions = {},
} = {}) {
  return async function scan(target, { authorized = false } = {}) {
    try {
      const validatedTarget = await validator(target, { ...validationOptions, authorized });
      const response = await httpClient(validatedTarget);
      const findings = await analyzer(validatedTarget, response);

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

module.exports = { createScanner, scan };
