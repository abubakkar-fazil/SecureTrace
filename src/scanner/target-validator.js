const dns = require('node:dns').promises;
const net = require('node:net');
const { ScannerError } = require('./errors');

const DEFAULT_DNS_TIMEOUT_MS = 5_000;
const DNS_TIMEOUT_MESSAGE = 'The target hostname could not be resolved before the scan deadline.';

function lookupWithTimeout(lookup, hostname, timeoutMs) {
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    return Promise.reject(new ScannerError('REQUEST_TIMEOUT', DNS_TIMEOUT_MESSAGE));
  }

  let timeout;
  const lookupPromise = Promise.resolve().then(() => lookup(hostname, { all: true, verbatim: true }));
  const timeoutPromise = new Promise((resolve, reject) => {
    timeout = setTimeout(() => reject(new ScannerError('REQUEST_TIMEOUT', DNS_TIMEOUT_MESSAGE)), timeoutMs);
  });

  return Promise.race([lookupPromise, timeoutPromise]).finally(() => clearTimeout(timeout));
}

function ipv4ToNumber(address) {
  return address.split('.').reduce((value, part) => ((value * 256) + Number(part)) >>> 0, 0);
}

function ipv6ToBigInt(address) {
  let normalized = address.toLowerCase();
  const embeddedIpv4 = normalized.match(/(?:^|:)(\d+\.\d+\.\d+\.\d+)$/);

  if (embeddedIpv4) {
    const number = ipv4ToNumber(embeddedIpv4[1]);
    normalized = normalized.replace(embeddedIpv4[1], `${(number >>> 16).toString(16)}:${(number & 0xffff).toString(16)}`);
  }

  const halves = normalized.split('::');
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves[1] ? halves[1].split(':') : [];
  const missing = 8 - left.length - right.length;
  const groups = halves.length === 2
    ? [...left, ...Array(Math.max(0, missing)).fill('0'), ...right]
    : normalized.split(':');

  if (groups.length !== 8) {
    return null;
  }

  return groups.reduce((value, group) => (value << 16n) | BigInt(`0x${group || '0'}`), 0n);
}

function isInIpv4Range(address, network, prefix) {
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (ipv4ToNumber(address) & mask) === (ipv4ToNumber(network) & mask);
}

function isInIpv6Range(address, network, prefix) {
  const value = ipv6ToBigInt(address);
  const networkValue = ipv6ToBigInt(network);
  if (value === null || networkValue === null) {
    return false;
  }

  const mask = ((1n << BigInt(prefix)) - 1n) << BigInt(128 - prefix);
  return (value & mask) === (networkValue & mask);
}

const blockedIpv4Ranges = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['198.51.100.0', 24],
  ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
];

function isIpv4MappedIpv6(address) {
  return isInIpv6Range(address, '::ffff:0:0', 96);
}

function mappedIpv4Address(address) {
  const value = ipv6ToBigInt(address);
  if (value === null) {
    return null;
  }
  const mappedValue = Number(value & 0xffffffffn);
  return [24, 16, 8, 0].map((shift) => (mappedValue >>> shift) & 255).join('.');
}

function isForbiddenAddress(address, { productionMode }) {
  const family = net.isIP(address);
  if (family === 4) {
    if (address === '127.0.0.1' || isInIpv4Range(address, '127.0.0.0', 8)) {
      return 'loopback';
    }
    if (productionMode && blockedIpv4Ranges.some(([network, prefix]) => isInIpv4Range(address, network, prefix))) {
      return 'private, link-local, multicast, or reserved';
    }
    return null;
  }

  if (family === 6) {
    if (isIpv4MappedIpv6(address)) {
      const embeddedAddress = mappedIpv4Address(address);
      if (isInIpv4Range(embeddedAddress, '127.0.0.0', 8)) {
        return 'loopback';
      }
      return productionMode && blockedIpv4Ranges.some(([network, prefix]) => isInIpv4Range(embeddedAddress, network, prefix))
        ? 'private, link-local, multicast, or reserved'
        : null;
    }

    if (address === '::1' || address === '::') {
      return 'loopback or unspecified';
    }
    if (productionMode) {
      const isGlobalUnicast = isInIpv6Range(address, '2000::', 3);
      const reservedRanges = [
        ['2001::', 23], // IETF protocol assignments, including ORCHID and Teredo.
        ['2001:db8::', 32], // Documentation.
        ['2002::', 16], // 6to4 can encode an untrusted IPv4 destination.
        ['3fff::', 20], // Documentation.
      ];
      if (!isGlobalUnicast || reservedRanges.some(([network, prefix]) => isInIpv6Range(address, network, prefix))) {
        return 'private, link-local, multicast, or reserved';
      }
    }
    return null;
  }

  return 'invalid IP address';
}

async function validateTarget(target, {
  authorized = false,
  productionMode = true,
  lookup = dns.lookup,
  timeoutMs = DEFAULT_DNS_TIMEOUT_MS,
} = {}) {
  if (authorized !== true) {
    throw new ScannerError('AUTHORIZATION_REQUIRED', 'Confirm that you are authorized to scan this target.');
  }

  let url;
  try {
    url = new URL(target);
  } catch (error) {
    throw new ScannerError('INVALID_TARGET', 'The target must be a valid HTTP or HTTPS URL.', { cause: error });
  }

  if (!['http:', 'https:'].includes(url.protocol) || !url.hostname || url.username || url.password) {
    throw new ScannerError('INVALID_TARGET', 'Use an HTTP or HTTPS URL without embedded credentials.');
  }

  const expectedPort = url.protocol === 'https:' ? '443' : '80';
  if (url.port && url.port !== expectedPort) {
    throw new ScannerError('UNSUPPORTED_PORT', `Only port ${expectedPort} is allowed for ${url.protocol.slice(0, -1)}.`);
  }

  const hostname = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (hostname === 'localhost' || hostname.endsWith('.localhost')) {
    throw new ScannerError('UNSAFE_TARGET', 'Localhost destinations are not allowed.');
  }

  let addresses;
  const directFamily = net.isIP(hostname);
  try {
    addresses = directFamily
      ? [{ address: hostname, family: directFamily }]
      : await lookupWithTimeout(lookup, hostname, timeoutMs);
  } catch (error) {
    if (error instanceof ScannerError && error.code === 'REQUEST_TIMEOUT') {
      throw error;
    }
    throw new ScannerError('DNS_RESOLUTION_FAILED', 'The target hostname could not be resolved.', { cause: error });
  }

  if (!Array.isArray(addresses) || addresses.length === 0) {
    throw new ScannerError('DNS_RESOLUTION_FAILED', 'The target hostname returned no valid IP addresses.');
  }

  const normalizedAddresses = addresses.map((entry) => {
    if (!entry || typeof entry.address !== 'string' || !net.isIP(entry.address)) {
      throw new ScannerError('DNS_RESOLUTION_FAILED', 'The target hostname returned an invalid IP address.');
    }
    return { address: entry.address, family: net.isIP(entry.address) };
  });

  for (const entry of normalizedAddresses) {
    const reason = isForbiddenAddress(entry.address, { productionMode });
    if (reason) {
      throw new ScannerError('UNSAFE_TARGET', `The target resolves to a ${reason} address.`);
    }
  }

  url.hash = '';
  return {
    url,
    hostname,
    port: Number(url.port || expectedPort),
    protocol: url.protocol,
    requestPath: `${url.pathname || '/'}${url.search}`,
    addresses: normalizedAddresses,
    selectedAddress: normalizedAddresses[0],
  };
}

module.exports = {
  validateTarget,
  isForbiddenAddress,
  DEFAULT_DNS_TIMEOUT_MS,
};
