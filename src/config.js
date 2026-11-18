const DEFAULTS = Object.freeze({
  port: 3000,
  scanRequestLimit: 10,
  scanRequestWindowMs: 60_000,
  maxConcurrentScans: 2,
  scanDeadlineMs: 10_000,
});

function readInteger(environment, name, defaultValue, minimum, maximum) {
  const rawValue = environment[name];
  if (rawValue === undefined || rawValue === '') return defaultValue;

  if (!/^[1-9]\d*$/.test(String(rawValue))) {
    throw new Error(`${name} must be a positive integer.`);
  }

  const value = Number(rawValue);
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw new Error(`${name} must be between ${minimum} and ${maximum}.`);
  }
  return value;
}

function loadConfig(environment = process.env) {
  return Object.freeze({
    port: readInteger(environment, 'PORT', DEFAULTS.port, 1, 65_535),
    scanRequestLimit: readInteger(environment, 'SCAN_REQUEST_LIMIT', DEFAULTS.scanRequestLimit, 1, 100_000),
    scanRequestWindowMs: readInteger(environment, 'SCAN_REQUEST_WINDOW_MS', DEFAULTS.scanRequestWindowMs, 1_000, 3_600_000),
    maxConcurrentScans: readInteger(environment, 'SCAN_MAX_CONCURRENT', DEFAULTS.maxConcurrentScans, 1, 100),
    scanDeadlineMs: readInteger(environment, 'SCAN_DEADLINE_MS', DEFAULTS.scanDeadlineMs, 1_000, 120_000),
  });
}

module.exports = { loadConfig, DEFAULTS };
