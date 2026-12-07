# SecureTrace

SecureTrace is an academic web application security audit dashboard. It performs passive checks of a caller-confirmed website's HTTP response configuration, persists scan results in SQLite, and presents scan history, findings, and downloadable PDF reports.

SecureTrace is a **passive security configuration auditing tool**, not a full penetration-testing framework. It does not exploit vulnerabilities, crawl a site, brute-force paths, or submit attack payloads.

## Problem statement

Web applications depend on HTTP security headers and cookie attributes to communicate browser-side protections. These settings can be difficult to review consistently, and configuration gaps may be overlooked during development. SecureTrace provides an educational workflow for inspecting selected response settings, explaining potential improvements, and keeping the results of completed checks available for review.

## Project objectives

- Demonstrate a modular web application with a browser dashboard, REST API, service layer, passive scanner, and relational database.
- Inspect selected security headers, cookie attributes, HTTPS usage, and information disclosure from one authorized HTTP(S) response.
- Apply URL, DNS, IP address, connection, and request-size safeguards to reduce server-side request forgery risk.
- Store scans and findings and allow users to review persisted results and generate a report without repeating a scan.
- Practice automated testing of input validation, scanner controls, persistence, API behavior, safe rendering, and report generation.

## Implemented features

- Dashboard metrics for total, completed, and failed scans; severity counts; and recent scan activity based on persisted history.
- A scan form with explicit caller authorization confirmation.
- Paginated scan history, individual scan details, and security findings.
- Passive checks for HTTPS usage, selected security headers, cookie attributes, and software disclosure headers.
- SQLite persistence for scans, findings, and database-layer remediation notes. Remediation-note operations are not exposed through the API or dashboard.
- PDF security reports generated from persisted records for completed scans. Report generation does not start a scan or modify scan data.
- Helmet security headers, bounded JSON request bodies, API validation, and process-local scan request and concurrency limits.
- Safe DOM rendering for API-provided browser content.

## Technology stack

- Node.js 22 or later, CommonJS, and the built-in `node:test` runner.
- Express 5 and Helmet.
- better-sqlite3 for SQLite storage.
- PDFKit for PDF report generation.
- HTML5, CSS3, and vanilla browser JavaScript using Fetch.

`dotenv` is listed as a dependency, but application code does not load `.env` files. Configure runtime values through the shell, service manager, container, or hosting platform.

## System architecture

The browser and API are served from the same Express application. Routes validate requests and call the scan service; the service coordinates the scanner and repositories. The scanner handles target validation and response analysis. The PDF generator reads scan details supplied by the existing scan service and formats them without writing to SQLite.

```text
Browser dashboard ── same-origin Fetch ── Express application
                                            ├── Static frontend
                                            ├── REST routes
                                            │     ├── Scan service
                                            │     │     ├── Scanner
                                            │     │     └── Repositories ── SQLite
                                            │     └── PDF report generator (read-only)
                                            └── Helmet and JSON parsing
```

### Scan flow

1. The browser submits a target URL and the caller's explicit authorization confirmation.
2. The API validates the request and checks the in-process request and concurrency limits.
3. The scan service stores the target origin, creates a scan record, and calls the scanner with the original URL.
4. The scanner validates the target and makes one bounded HTTP(S) request without following redirects.
5. The analyzer produces findings. The service stores the findings and completion state transactionally.
6. The dashboard reads persisted scan data. A PDF request reads the same persisted record and its findings; it does not rerun the scanner.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for module responsibilities and database relationships.

## Project structure

```text
securetrace/
├── data/                         # Local SQLite database created at runtime
├── docs/
│   ├── screenshots/              # Existing dashboard screenshots
│   ├── API.md
│   ├── ARCHITECTURE.md
│   ├── SECURITY.md
│   └── TESTING.md
├── public/
│   ├── app.js                    # Dashboard interactions and API requests
│   ├── index.html                # Semantic dashboard structure
│   └── styles.css                # Responsive dashboard styling
├── src/
│   ├── db/                       # SQLite initialization, migrations, repositories
│   ├── middleware/               # Scan request/concurrency limiter
│   ├── reports/                  # PDF report generation
│   ├── routes/                   # Express route handlers and API errors
│   ├── scanner/                  # Validation, HTTP client, analysis, orchestration
│   ├── services/                 # Scan and persistence coordination
│   └── server.js                 # Express application and local server startup
├── tests/                        # Database, scanner, API, service, and frontend tests
├── package.json
└── package-lock.json
```

## Requirements

- Ubuntu or another Node.js-supported operating system.
- Node.js 22 or later and npm.
- Git.
- A platform supported by the installed `better-sqlite3` package.

On Ubuntu, install Git if needed and check the available Node.js and npm versions:

```sh
sudo apt update
sudo apt install -y git
node --version
npm --version
```

Confirm that `node --version` reports v22 or later before continuing. The Node.js installation method depends on the Ubuntu release and should provide Node.js 22+; this project does not install Node.js itself.

## Installation and setup

Clone your hosted copy of the repository, replacing the placeholder with its Git URL:

```sh
git clone REPOSITORY_URL
cd securetrace
npm ci
```

`npm ci` installs the locked dependencies from `package-lock.json`. If the repository is already checked out, run the version check and `npm ci` from its root directory.

## Run SecureTrace

The application defaults to port `3000` and stores its SQLite database at `data/securetrace.db`. Run with defaults:

```sh
npm start
```

Then open <http://localhost:3000/>.

For development, Node's built-in watch mode restarts the application when source files change:

```sh
npm run dev
```

### Runtime configuration

Set these optional variables in the process environment. Invalid values cause startup validation to fail.

| Variable | Default | Allowed range | Purpose |
| --- | ---: | ---: | --- |
| `PORT` | `3000` | 1–65535 | HTTP listener port |
| `SCAN_REQUEST_LIMIT` | `10` | 1–100000 | Accepted scans per client per fixed window |
| `SCAN_REQUEST_WINDOW_MS` | `60000` | 1000–3600000 | Rate-limit window in milliseconds |
| `SCAN_MAX_CONCURRENT` | `2` | 1–100 | Concurrent scans in this Node.js process |
| `SCAN_DEADLINE_MS` | `10000` | 1000–120000 | Overall scan deadline, including DNS validation |

Example:

```sh
PORT=3000 SCAN_REQUEST_LIMIT=10 SCAN_REQUEST_WINDOW_MS=60000 \
SCAN_MAX_CONCURRENT=2 SCAN_DEADLINE_MS=10000 npm start
```

The limiter is in memory and process-local. It keys requests by the remote socket address and does not trust `X-Forwarded-For` by default.

## API endpoints

All endpoints use the same origin as the dashboard.

| Method and path | Purpose |
| --- | --- |
| `GET /api/health` | Return process health status. This is not a database readiness check. |
| `POST /api/scans` | Submit a passive scan request. Requires a non-empty `target` and exactly `"authorized": true`. |
| `GET /api/scans?limit=20&offset=0` | Retrieve bounded, paginated scan history. |
| `GET /api/scans/:scanId` | Retrieve a persisted scan and its findings. |
| `GET /api/scans/:scanId/findings` | Retrieve persisted findings for a scan. |
| `GET /api/scans/:scanId/report.pdf` | Download a PDF report for a completed persisted scan. |

Scan creation returns `201` only after completion and persistence. The authorization boolean is a caller attestation, **not authentication or ownership verification**. Reports are generated from stored scan and finding records and do not initiate scans. See [docs/API.md](docs/API.md) for request/response formats, pagination, and error codes.

## Passive scanning

For each accepted scan, SecureTrace makes one HTTP `GET` request to the validated target. It does not crawl the site, follow redirects, brute-force paths, or send exploit payloads. It checks selected response configuration, including HTTPS use, security headers, cookie attributes, and disclosure headers. The result is a limited observation of one response; it is not a complete assessment of the application.

## PDF reports

The scan-details view offers **Download PDF Report** only for completed scans. The report contains the target, scan metadata, an executive summary, counts for critical/high/medium/low/informational findings, persisted finding details, methodology, and a limitations disclaimer. Long text can flow across pages. The report is not a fresh scan and does not change stored records.

## Security measures

- HTTP(S)-only target validation; rejects embedded URL credentials, localhost, unsupported ports, and restricted IPv4/IPv6 destinations.
- Validates all DNS answers and connects to a validated address without a second hostname lookup; preserves HTTPS certificate and hostname verification.
- Uses one request, rejects redirects, and applies request/overall deadlines and a response-size cap.
- Uses Helmet, bounded JSON parsing, request validation, and generic API error responses.
- Applies in-memory per-client request and process-wide concurrent scan limits.
- Uses parameterized SQLite statements, constraints, per-connection foreign-key enforcement, transactions for related scan writes, and restrictive POSIX database permissions.
- Renders untrusted API values as text in the browser.

These controls reduce risk but do not prove target ownership or make the app production-ready. The checkbox is not authentication. The project does not have login or registration routes, identity checks, or an active user/session flow. A users/sessions database foundation and nullable scan-owner column exist but are not currently used by the API. Rate limiting is not shared across processes. SQLite is not encrypted. See [docs/SECURITY.md](docs/SECURITY.md) for detailed limitations and deployment considerations.

## Tests

Run the complete built-in test suite:

```sh
npm test
```

Optional quality checks:

```sh
npm audit
git diff --check
```

The tests use temporary databases, injected scanner dependencies, local API test servers, and mocked browser APIs; they do not scan external websites. The latest full test run during this submission review reported **98 passed, 0 failed**. `npm audit` requires npm registry access. Additional coverage details are in [docs/TESTING.md](docs/TESTING.md).

## Screenshots

These existing screenshots were captured from the running application in Firefox at a 1440 × 900 viewport. They use an isolated temporary database with labeled demonstration records; no target websites were contacted and no scan was submitted. The scan-details screenshot shows an empty-findings state rather than fabricated findings.

### Dashboard

![SecureTrace dashboard overview with demonstration data](docs/screenshots/dashboard.png)

### New Scan

![SecureTrace new scan form with authorization unchecked](docs/screenshots/new-scan.png)

### Scan History

![SecureTrace scan history with demonstration records](docs/screenshots/scan-history.png)

### Scan Details

![SecureTrace scan details with no findings in the demonstration record](docs/screenshots/scan-details.png)

## Known limitations and future work

- There is no login, registration, authentication middleware, active session handling, or target ownership verification. The database contains preparatory users/session tables, but the application does not use them for identity or authorization.
- The caller's authorization checkbox is self-attestation only.
- The scan limiter is process-local and not suitable as a shared distributed limit.
- A scan observes one response and cannot establish that an application is free of vulnerabilities.
- Remediation-note storage exists in the database layer but has no API or dashboard workflow.
- The SQLite database and backups are not encrypted.
- Frontend automated tests use a mocked DOM and are not a substitute for browser, assistive-technology, or penetration testing.

Possible future enhancements (not implemented) include authentication and target ownership verification, a remediation management interface, distributed rate limiting, and more advanced report customization and export options.
