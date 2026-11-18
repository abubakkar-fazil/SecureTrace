const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const { ScannerError } = require('./errors');

const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024;

function createHttpClient({
  httpModule = http,
  httpsModule = https,
  timeoutMs = DEFAULT_TIMEOUT_MS,
  maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES,
} = {}) {
  return function retrieveResponse(validatedTarget, { timeoutMs: requestedTimeoutMs } = {}) {
    const transport = validatedTarget.protocol === 'https:' ? httpsModule : httpModule;
    const selectedAddress = validatedTarget.selectedAddress;
    const effectiveTimeoutMs = requestedTimeoutMs === undefined
      ? timeoutMs
      : Math.min(timeoutMs, requestedTimeoutMs);

    if (!Number.isFinite(effectiveTimeoutMs) || effectiveTimeoutMs <= 0) {
      return Promise.reject(new ScannerError('REQUEST_TIMEOUT', 'The scan deadline has expired.'));
    }

    if (!selectedAddress || !net.isIP(selectedAddress.address)) {
      return Promise.reject(new ScannerError('INVALID_VALIDATED_TARGET', 'A validated IP address is required.'));
    }

    return new Promise((resolve, reject) => {
      let settled = false;
      let bytesRead = 0;
      const finish = (error, response) => {
        if (settled) return;
        settled = true;
        clearTimeout(timeout);
        if (error) reject(error);
        else resolve(response);
      };

      const lookup = (_hostname, options, callback) => {
        if (typeof options === 'function') {
          callback = options;
          options = {};
        }
        const value = { address: selectedAddress.address, family: selectedAddress.family };
        if (options && options.all) {
          callback(null, [value]);
        } else {
          callback(null, value.address, value.family);
        }
      };

      const requestOptions = {
        protocol: validatedTarget.protocol,
        hostname: validatedTarget.hostname,
        port: validatedTarget.port,
        path: validatedTarget.requestPath,
        method: 'GET',
        headers: {
          Accept: '*/*',
          'Accept-Encoding': 'identity',
          Connection: 'close',
        },
        lookup,
        maxHeaderSize: 16 * 1024,
      };

      if (validatedTarget.protocol === 'https:' && !net.isIP(validatedTarget.hostname)) {
        requestOptions.servername = validatedTarget.hostname;
        requestOptions.rejectUnauthorized = true;
      }

      let request;
      let timeout;
      try {
        request = transport.request(requestOptions, (response) => {
          const statusCode = response.statusCode || 0;
          if (statusCode >= 300 && statusCode < 400) {
            finish(new ScannerError('REDIRECT_REJECTED', 'The target returned a redirect; redirects are not followed.'));
            response.destroy();
            request.destroy();
            return;
          }

          const contentLength = Number(response.headers['content-length']);
          if (Number.isFinite(contentLength) && contentLength > maxResponseBytes) {
            finish(new ScannerError('RESPONSE_TOO_LARGE', 'The target response exceeds the configured size limit.'));
            response.destroy();
            request.destroy();
            return;
          }

          response.on('data', (chunk) => {
            bytesRead += Buffer.byteLength(chunk);
            if (bytesRead > maxResponseBytes) {
              finish(new ScannerError('RESPONSE_TOO_LARGE', 'The target response exceeds the configured size limit.'));
              response.destroy();
              request.destroy();
            }
          });
          response.on('end', () => finish(null, {
            statusCode,
            headers: response.headers,
            bytesRead,
          }));
          response.on('error', (error) => finish(new ScannerError('NETWORK_ERROR', 'The target response could not be read.', { cause: error })));
          response.on('aborted', () => finish(new ScannerError('NETWORK_ERROR', 'The target ended its response unexpectedly.')));
        });

        request.on('error', (error) => {
          const scannerError = error instanceof ScannerError
            ? error
            : new ScannerError('NETWORK_ERROR', 'The target request failed.', { cause: error });
          finish(scannerError);
        });

        timeout = setTimeout(() => {
          const error = new ScannerError('REQUEST_TIMEOUT', 'The target did not respond before the request timeout.');
          request.destroy(error);
        }, effectiveTimeoutMs);
        request.end();
      } catch (error) {
        finish(new ScannerError('NETWORK_ERROR', 'The target request could not be started.', { cause: error }));
      }
    });
  };
}

const retrieveResponse = createHttpClient();

module.exports = {
  createHttpClient,
  retrieveResponse,
  DEFAULT_TIMEOUT_MS,
  DEFAULT_MAX_RESPONSE_BYTES,
};
