const assert = require('node:assert/strict');
const test = require('node:test');
const { analyzeResponse } = require('../../src/scanner/analyzer');

function analyze(headers, protocol = 'https:') {
  return analyzeResponse({ protocol }, { statusCode: 200, headers });
}

test('reports missing security headers with allowed severities and finding fields', () => {
  const findings = analyze({});
  const rules = findings.map((finding) => finding.rule_id);

  assert.ok(rules.includes('WEB-CSP'));
  assert.ok(rules.includes('WEB-HSTS'));
  assert.ok(rules.includes('WEB-NOSNIFF'));
  assert.ok(rules.includes('WEB-REFERRER'));
  assert.ok(rules.includes('WEB-FRAME-OPTIONS'));
  for (const finding of findings) {
    assert.deepEqual(Object.keys(finding).sort(), [
      'description', 'evidence', 'recommendation', 'rule_id', 'severity', 'status', 'title',
    ]);
    assert.ok(['info', 'low', 'medium', 'high', 'critical'].includes(finding.severity));
    assert.equal(finding.status, 'open');
  }
  assert.ok(findings.every((finding) => finding.severity !== 'critical'));
});

test('accepts CSP frame-ancestors as frame protection', () => {
  const findings = analyze({ 'content-security-policy': "default-src 'self'; frame-ancestors 'none'" });
  assert.equal(findings.some((finding) => finding.rule_id === 'WEB-FRAME-OPTIONS'), false);
});

test('checks multiple Set-Cookie headers without retaining cookie values', () => {
  const findings = analyze({
    'set-cookie': [
      'session=secret-one; Path=/; Secure; HttpOnly; SameSite=Lax',
      'preference=secret-two; Path=/',
    ],
  });
  const cookieFindings = findings.filter((finding) => finding.rule_id.startsWith('COOKIE-'));

  assert.equal(cookieFindings.length, 3);
  assert.ok(cookieFindings.every((finding) => !finding.evidence.includes('secret-one')));
  assert.ok(cookieFindings.every((finding) => !finding.evidence.includes('secret-two')));
  assert.ok(cookieFindings.some((finding) => finding.evidence.includes('header 2')));
});

test('detects implementation disclosure and insecure HTTP without overstating severity', () => {
  const findings = analyze({ server: 'ExampleServer/1.2', 'x-powered-by': 'ExampleFramework' }, 'http:');
  assert.ok(findings.some((finding) => finding.rule_id === 'INFO-SERVER' && finding.severity === 'info'));
  assert.ok(findings.some((finding) => finding.rule_id === 'INFO-POWERED-BY'));
  assert.ok(findings.some((finding) => finding.rule_id === 'WEB-HTTPS' && finding.severity === 'medium'));
  assert.ok(!findings.some((finding) => finding.rule_id === 'WEB-HSTS'));
});
