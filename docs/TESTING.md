# SecureTrace Testing

## Strategy

SecureTrace uses Node's built-in test runner (`node:test`) and assertions. Tests avoid making scan requests to real external websites:

- Database tests create temporary SQLite databases, close connections, and clean up database and sidecar files.
- Scanner tests inject DNS lookups and HTTP/HTTPS transports to verify validation and request behavior.
- API tests run an Express app on a local loopback server with injected services and repositories.
- Frontend tests run `public/app.js` in a Node VM with mocked DOM elements and API responses.

## Run the checks

```sh
npm test
npm audit
git diff --check
```

`npm test` executes every `*.test.js` file using `node --test`. `npm audit` checks installed dependency advisories and requires registry access. `git diff --check` checks patch whitespace; it does not replace tests or code review.

## Test organization and coverage

| Test file/group | Coverage |
| --- | --- |
| `tests/health.test.js` | Health endpoint and JSON 404 behavior. |
| `tests/config.test.js` | Environment defaults, valid overrides, and invalid/range handling. |
| `tests/database.test.js` | Initialization, foreign keys, constraints, cascade deletion, persistence, UTC-related records, cleanup, and POSIX permission behavior. |
| `tests/services/scan-service.test.js` | Scan status transitions, zero/multiple findings, persistence, scanner/database failures, and transaction rollback. |
| `tests/routes/scan-routes.test.js` | API validation, pagination, scan retrieval, error formats, rate/concurrency rejection, `Retry-After`, spoofed forwarded-header resistance, and permit release. |
| `tests/scanner/analyzer.test.js` | Security-header, cookie-attribute, severity, and disclosure analysis. |
| `tests/scanner/target-validator.test.js` | URL authorization/format, supported ports, empty or mixed DNS results, and IPv4/IPv6 restrictions. |
| `tests/scanner/scanner.test.js` | One-request orchestration, pinned IP use, HTTPS hostname verification, redirect rejection, timeouts/deadlines, and response-size limits. |
| `tests/frontend/dashboard-stats.test.js` | Global statistics, bounded findings concurrency, empty/error states, safe text rendering, and failed scan refresh. |
| `tests/frontend/scan-details.test.js` | Detail and finding retrieval, selection, missing/empty/error states, safe rendering, and stale response prevention. |
| `tests/frontend/ui-interactions.test.js` | Form validation, authorization confirmation, loading/success/failure, duplicate prevention, navigation, pagination, and responsive CSS source rules. |
| `tests/frontend/dashboard-accessibility.test.js` | Table keyboard focus/label, visible focus, form labels/live regions, selected contrast pairs, and reduced-motion declaration. |
| `tests/gitignore.test.js` | SQLite database and journal/WAL/shared-memory ignore patterns. |

## Security regression coverage

The automated scanner suite uses mocked DNS and HTTP responses to test private/reserved IP rejection, mixed public/private DNS responses, empty DNS results, IPv4-mapped IPv6, DNS and overall deadlines, no continuation after late DNS, validated-IP connection pinning, HTTPS hostname verification settings, redirect rejection, single-request behavior, controlled failures, and response-size limits. Route tests verify that rejected requests do not call the scan service, rate/concurrency permits are released, `429` responses include `Retry-After`, and spoofed `X-Forwarded-For` does not change client identity.

Database tests use isolated temporary stores. Frontend tests pass untrusted strings through the mocked API and assert they are represented as text; no test sends real scan traffic to an external target.

## Verified results

Most recent complete verification for this documentation checkpoint:

- `npm test`: **80 passed, 0 failed**.
- `npm audit`: **0 vulnerabilities**.
- `git diff --check`: **passed**.

These are automated local checks. Frontend unit-style tests use a mocked DOM. They do not claim actual browser rendering, real desktop/tablet/mobile screenshots, screen-reader testing, or an external penetration test.

## Limitations

- Mock DOMs do not reproduce browser layout engines, all native form behavior, or assistive technology.
- CSS tests inspect selected breakpoints, styles, contrast pairs, and accessibility declarations in source; they do not verify rendered pixel contrast at a viewport.
- Loopback API tests do not model production reverse proxies or multi-process deployment.
- Injected DNS/HTTP tests provide deterministic coverage but cannot reproduce every public DNS, TLS, proxy, kernel, or network condition.
- A clean dependency audit is limited to advisories known to npm at the time it runs.
