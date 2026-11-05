class ScannerError extends Error {
  constructor(code, message, options = {}) {
    super(message, options);
    this.name = 'ScannerError';
    this.code = code;
  }
}

module.exports = { ScannerError };
