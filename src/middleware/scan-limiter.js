const MAX_TRACKED_CLIENTS = 10_000;

function createScanLimiter({
  requestLimit = 10,
  windowMs = 60_000,
  maxConcurrentScans = 2,
  now = Date.now,
  maxTrackedClients = MAX_TRACKED_CLIENTS,
} = {}) {
  const clientWindows = new Map();
  let activeScans = 0;

  function removeExpiredWindows(currentTime) {
    for (const [clientAddress, window] of clientWindows) {
      if (window.expiresAt <= currentTime) {
        clientWindows.delete(clientAddress);
      }
    }
  }

  function acquire(clientAddress) {
    const currentTime = now();
    removeExpiredWindows(currentTime);

    const key = typeof clientAddress === 'string' && clientAddress.length > 0
      ? clientAddress
      : 'unknown';
    const existingWindow = clientWindows.get(key);
    const windowStart = Math.floor(currentTime / windowMs) * windowMs;
    const window = existingWindow && existingWindow.expiresAt > currentTime
      ? existingWindow
      : { count: 0, expiresAt: windowStart + windowMs };

    if (window.count >= requestLimit) {
      return {
        allowed: false,
        reason: 'rate_limit',
        retryAfterSeconds: Math.max(1, Math.ceil((window.expiresAt - currentTime) / 1000)),
      };
    }

    if (activeScans >= maxConcurrentScans) {
      return { allowed: false, reason: 'concurrency', retryAfterSeconds: 1 };
    }

    if (!existingWindow && clientWindows.size >= maxTrackedClients) {
      return { allowed: false, reason: 'capacity', retryAfterSeconds: 1 };
    }

    window.count += 1;
    clientWindows.set(key, window);
    activeScans += 1;

    let released = false;
    return {
      allowed: true,
      release() {
        if (released) return;
        released = true;
        activeScans -= 1;
      },
    };
  }

  return { acquire };
}

module.exports = { createScanLimiter, MAX_TRACKED_CLIENTS };
