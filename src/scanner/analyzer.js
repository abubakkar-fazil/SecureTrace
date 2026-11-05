function headerValue(headers, name) {
  const key = Object.keys(headers || {}).find((headerName) => headerName.toLowerCase() === name.toLowerCase());
  return key ? headers[key] : undefined;
}

function textHeader(value) {
  return Array.isArray(value) ? value.join(', ') : typeof value === 'string' ? value : '';
}

function addFinding(findings, ruleId, title, description, severity, evidence, recommendation) {
  findings.push({
    rule_id: ruleId,
    title,
    description,
    severity,
    evidence,
    recommendation,
    status: 'open',
  });
}

function analyzeResponse(validatedTarget, response) {
  const findings = [];
  const headers = response.headers || {};
  const httpsUsed = validatedTarget.protocol === 'https:';

  if (!httpsUsed) {
    addFinding(findings, 'WEB-HTTPS', 'HTTPS is not used',
      'The target was requested over unencrypted HTTP, so traffic can be observed or modified in transit.',
      'medium', 'The target URL uses the http scheme.', 'Serve the site over HTTPS and redirect HTTP requests to HTTPS.');
  }

  const csp = textHeader(headerValue(headers, 'content-security-policy'));
  if (!csp) {
    addFinding(findings, 'WEB-CSP', 'Content Security Policy is missing',
      'The response does not define a Content Security Policy to limit the sources a browser may load.',
      'medium', 'Content-Security-Policy response header is absent.', 'Add a Content-Security-Policy suited to the application.');
  }

  if (httpsUsed && !headerValue(headers, 'strict-transport-security')) {
    addFinding(findings, 'WEB-HSTS', 'HTTP Strict Transport Security is missing',
      'The HTTPS response does not ask browsers to use HTTPS for future visits.',
      'low', 'Strict-Transport-Security response header is absent.', 'Consider adding a carefully tested Strict-Transport-Security policy.');
  }

  if (!headerValue(headers, 'x-content-type-options')) {
    addFinding(findings, 'WEB-NOSNIFF', 'Content type sniffing protection is missing',
      'The response does not disable browser MIME type sniffing.', 'low',
      'X-Content-Type-Options response header is absent.', 'Set X-Content-Type-Options to nosniff.');
  }

  if (!headerValue(headers, 'referrer-policy')) {
    addFinding(findings, 'WEB-REFERRER', 'Referrer Policy is missing',
      'The response does not define how much referrer information browsers should send.', 'low',
      'Referrer-Policy response header is absent.', 'Set a Referrer-Policy appropriate for the site, such as strict-origin-when-cross-origin.');
  }

  const frameOptions = textHeader(headerValue(headers, 'x-frame-options'));
  const hasFrameAncestors = /(?:^|;)\s*frame-ancestors(?:\s|;|$)/i.test(csp);
  if (!frameOptions && !hasFrameAncestors) {
    addFinding(findings, 'WEB-FRAME-OPTIONS', 'Frame embedding protection is missing',
      'The response does not define X-Frame-Options or a Content Security Policy frame-ancestors directive.',
      'medium', 'Neither X-Frame-Options nor CSP frame-ancestors is present.',
      'Restrict framing with X-Frame-Options or CSP frame-ancestors.');
  }

  const cookieHeaders = headerValue(headers, 'set-cookie');
  const cookies = cookieHeaders === undefined ? [] : Array.isArray(cookieHeaders) ? cookieHeaders : [cookieHeaders];
  cookies.forEach((cookieHeader, index) => {
    const attributes = cookieHeader.split(';').slice(1).map((attribute) => attribute.trim().toLowerCase());
    const evidencePrefix = `Set-Cookie header ${index + 1}`;
    if (!attributes.some((attribute) => attribute === 'secure')) {
      addFinding(findings, 'COOKIE-SECURE', 'Cookie is missing the Secure attribute',
        'A cookie was set without requiring HTTPS for transmission.', 'medium',
        `${evidencePrefix} is missing Secure; cookie value omitted.`, 'Add the Secure attribute to cookies that should only travel over HTTPS.');
    }
    if (!attributes.some((attribute) => attribute === 'httponly')) {
      addFinding(findings, 'COOKIE-HTTPONLY', 'Cookie is missing the HttpOnly attribute',
        'A cookie was set without preventing access from client-side scripts.', 'low',
        `${evidencePrefix} is missing HttpOnly; cookie value omitted.`, 'Add HttpOnly to cookies that do not need client-side script access.');
    }
    if (!attributes.some((attribute) => attribute.startsWith('samesite='))) {
      addFinding(findings, 'COOKIE-SAMESITE', 'Cookie is missing the SameSite attribute',
        'A cookie was set without an explicit cross-site request policy.', 'low',
        `${evidencePrefix} is missing SameSite; cookie value omitted.`, 'Set an appropriate SameSite attribute for the cookie.');
    }
  });

  for (const [headerName, ruleId, title] of [
    ['server', 'INFO-SERVER', 'Server header discloses implementation details'],
    ['x-powered-by', 'INFO-POWERED-BY', 'X-Powered-By header discloses implementation details'],
  ]) {
    const value = textHeader(headerValue(headers, headerName));
    if (value) {
      const safeValue = value.replace(/[\r\n\u0000-\u001f]/g, ' ').slice(0, 120);
      addFinding(findings, ruleId, title,
        'The response includes a header that may reveal server software or framework details.',
        'info', `${headerName}: ${safeValue}`, 'Consider removing or minimizing software-identifying response headers.');
    }
  }

  return findings;
}

module.exports = { analyzeResponse };
