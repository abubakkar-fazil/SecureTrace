# SecureTrace

SecureTrace is an academic web application security audit dashboard. It performs a passive configuration check against one caller-authorized website, saves the scan and its findings in SQLite, and displays persisted results in a browser dashboard.

## Problem and objectives

Websites can omit browser security headers or cookie protections. SecureTrace demonstrates how to inspect those response settings, provide practical findings, and keep a local history for review. The project aims to:

- Provide a responsive dashboard for scan history, scan details, and findings.
- Make one safe HTTP or HTTPS request for a caller-confirmed target.
- Reduce SSRF risk through URL, DNS, and IP address validation.
- Persist scans, findings, and remediation notes in a local SQLite database.
- Keep HTTP routes, scan coordination, scanning, and database access in separate modules.

SecureTrace is not a penetration-testing tool. It does not exploit vulnerabilities, crawl pages, brute-force paths, or submit attack payloads.

## Features

- Scan totals, severity counts, and recent completed activity based on persisted history.
- Scan form with required authorization confirmation.
- Paginated scan history and per-scan findings.
- Passive checks for HTTPS, selected security headers, cookie attributes, and software disclosure headers.
- SQLite persistence for scans, findings, and remediation notes.
- JSON API errors, Helmet security headers, bounded JSON request bodies, and in-process scan request/concurrency limits.
- Safe DOM rendering of API values in the browser.

## Technology

- Node.js 22 or later, CommonJS, and the built-in `node:test` runner.
- Express 5 and Helmet.
- better-sqlite3.
- HTML, CSS, and browser-native JavaScript using Fetch.

`dotenv` is listed in the package manifest, but application code does not load `.env` files. Runtime configuration must be supplied by the shell, service manager, container, or hosting platform.

## Requirements

- Node.js 22 or later.
- npm.
- A platform supported by the installed `better-sqlite3` package.

## Install and run locally

From the project directory:

```sh
npm install
npm start
```

Open <http://localhost:3000/>. Express serves the dashboard and API from the same origin. On startup, the application creates `data/` and initializes `data/securetrace.db` if needed.

For development with Node's built-in watch mode:

```sh
npm run dev
```

The server defaults to port `3000`. If that port is in use, configure `PORT` as shown below. The app loads its production database and starts listening only when `src/server.js` is run directly; importing it for tests does not start a server.

## Runtime configuration

Set these variables in the runtime environment. The application validates integer values and stops at startup for invalid settings.

| Variable | Default | Allowed range | Purpose |
| --- | ---: | ---: | --- |
| `PORT` | `3000` | 1–65535 | HTTP listener port |
| `SCAN_REQUEST_LIMIT` | `10` | 1–100000 | Accepted scan submissions per client per fixed window |
| `SCAN_REQUEST_WINDOW_MS` | `60000` | 1000–3600000 | Rate-limit window in milliseconds |
| `SCAN_MAX_CONCURRENT` | `2` | 1–100 | Simultaneous scans in this process |
| `SCAN_DEADLINE_MS` | `10000` | 1000–120000 | Overall scanner deadline, including DNS validation |

Example:

```sh
PORT=3000 SCAN_REQUEST_LIMIT=10 SCAN_REQUEST_WINDOW_MS=60000 \
SCAN_MAX_CONCURRENT=2 SCAN_DEADLINE_MS=10000 npm start
```

The rate limiter is in memory and process-local. It uses the remote socket address and does not trust `X-Forwarded-For` by default. See [Security](docs/SECURITY.md) before exposing the app beyond a local demo.

## Tests and quality checks

```sh
npm test
npm audit
git diff --check
```

Tests use temporary databases, injected DNS/HTTP behavior, mocked browser APIs, and local loopback API servers. Automated tests do not scan public websites. See [Testing](docs/TESTING.md) for coverage and verified results.

## API overview

| Method and route | Purpose |
| --- | --- |
| `GET /api/health` | Health status |
| `POST /api/scans` | Validate, run, and persist one website scan |
| `GET /api/scans?limit=20&offset=0` | Retrieve paginated scan history |
| `GET /api/scans/:scanId` | Retrieve one persisted scan and findings |
| `GET /api/scans/:scanId/findings` | Retrieve findings for a scan |

Scan creation requires a non-empty `target` string and `authorized: true`. That boolean is caller confirmation, not authentication or proof of ownership. See the [API reference](docs/API.md) for response formats and status codes.

## Security features and limitations

The scanner validates HTTP(S) URLs, rejects embedded credentials and unsupported ports, validates all DNS answers, pins the connection to a validated address, verifies HTTPS certificates, rejects redirects, and enforces time and response-size limits. Helmet, API validation, SQLite constraints, foreign-key enforcement, POSIX file permissions, and process-local rate/concurrency controls add further safeguards.

These protections do not establish who the caller is or whether they own a public target. There is no authentication, user or target authorization system, shared multi-process rate limiter, database encryption, or external penetration-test result. The application should remain a trusted local demonstration unless deployment-specific identity, access, egress, TLS, monitoring, and storage controls are added. Full limitations are in [Security](docs/SECURITY.md).

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [API reference](docs/API.md)
- [Security notes](docs/SECURITY.md)
- [Testing](docs/TESTING.md)
