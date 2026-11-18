# SecureTrace Architecture

## System overview

SecureTrace is a CommonJS Node.js application. One Express process serves a static browser dashboard and JSON API, coordinates passive scans, and reads/writes a local SQLite database.

```text
Browser: public HTML / CSS / JavaScript
              │ same-origin Fetch API
              ▼
Express + Helmet ── scan routes and request validation
              │                         │
              │ static files            ▼
              │                    in-process scan limiter
              │                         │
              │                         ▼
              │                    scan service
              │                    ├── target validator
              │                    ├── one-request HTTP client
              │                    └── security analyzer
              │                         │
              └─────────────────────────┴── repositories
                                               │
                                               ▼
                                  SQLite: data/securetrace.db
```

## Frontend

- `public/index.html` defines semantic sections for overview, new scan, scan history, scan details, and findings.
- `public/styles.css` styles the dashboard, responsive layouts, status/severity badges, focus indicators, horizontal table scrolling, and reduced motion.
- `public/app.js` handles same-origin API requests, navigation, form submission, history pagination, scan details, findings, and dashboard statistics.
- API data is rendered with DOM methods and text nodes rather than assigning untrusted values to `innerHTML`. Statistics scan paginated history and fetch findings with at most four concurrent requests. In-memory caches avoid some repeated detail/finding requests; browser storage is not used for scan data.

The browser is a client only. It does not perform target validation or scanning; those responsibilities remain on the server.

## Backend modules

- `src/server.js` creates the Express app, installs Helmet and a 16 KiB JSON parser, registers health/API routes, serves `public/`, and returns a JSON 404 for unmatched paths. It opens the production database and listens only when executed directly, which keeps imports usable in tests.
- `src/routes/scan-routes.js` validates request bodies, scan IDs and pagination, calls injected services/repositories, serializes response fields, and maps exceptions to safe JSON errors.
- `src/config.js` reads and validates `PORT`, scan request/concurrency settings, and the overall deadline from the runtime environment. It does not load `.env` files.
- `src/middleware/scan-limiter.js` maintains a fixed-window per-socket-address request limit and a process-wide active-scan cap. Acquired permits are released after the route completes.
- `src/services/scan-service.js` manages scan persistence and status transitions, passes the original target to the scanner, saves findings and completion atomically, and attempts a separate failed-status update after scanner or finding persistence failures.
- `src/scanner/` separates URL/DNS validation, a pinned HTTP/HTTPS request, response analysis, error types, and orchestration under an overall deadline.
- `src/db/database.js` creates connections, enables foreign keys per connection, and applies/requires restrictive permissions on POSIX systems.
- `src/db/repositories.js` contains parameterized SQL access and transaction operations. `src/db/schema.sql` defines tables, constraints, indexes, UTC timestamp defaults, and cascading foreign keys.

## REST API flow

The dashboard sends relative `/api/...` requests to the same origin. The create-scan route requires a non-empty target and the exact boolean `authorized: true`, rejects extra fields, and validates the request before obtaining a scan permit. The target is passed unchanged to the service and scanner; the service stores the URL origin only. See [API](API.md) for endpoint formats.

The health endpoint responds without opening the database. At production startup the database is initialized, a configured scanner/service/limiter is created, and then the listener starts. Unknown routes return JSON 404 responses. The app module can be imported without opening a production database or starting a listener.

## Database model

| Table | Data and relationship |
| --- | --- |
| `scans` | Target origin, scan type, status, creation time, and optional completion time. |
| `findings` | Rule ID, title, description, severity, evidence, recommendation, status, and timestamps; `scan_id` references `scans.id` with `ON DELETE CASCADE`. |
| `remediation_notes` | Note, previous/new status, and creation time; `finding_id` references `findings.id` with `ON DELETE CASCADE`. `previous_status` may be `NULL`. |

Schema constraints limit status/severity values and require essential fields. Indexes support scan history/status and finding/note lookups. SQLite connections enable foreign-key enforcement. Timestamp defaults and updates use UTC text ending in `Z`. Findings plus completion are committed in one transaction; a remediation note plus its finding status update also share a transaction. Repositories include remediation-note functionality, but there is no REST route or dashboard workflow for notes.

## Scan workflow and data flow

1. Express parses bounded JSON and the route validates its shape and authorization attestation.
2. The limiter checks the caller's socket address and process concurrency. A rejected request returns `429` before the scan service can create a record.
3. The service extracts and stores only the target origin, creates a `pending` row, then transitions it to `running`.
4. The scanner receives the original target and validates the scheme, credentials, port, hostname, DNS results, and destination addresses.
5. The HTTP client makes one `GET` request to the first validated address, does not follow redirects, enforces HTTPS certificate checks, and bounds request time and response bytes.
6. The analyzer checks response security configuration and creates structured findings. It does not persist response bodies or complete cookie values.
7. The service inserts findings and marks the scan `completed` in one database transaction. If scanning or finding persistence fails, it attempts to mark the scan `failed` in a separate operation.
8. The route returns `201` only for completed persisted results and releases its permit in a `finally` block.

Malformed URL values and non-HTTP(S) schemes fail while deriving the stored origin, before the scan row is created. A parseable target that later fails scanner checks, such as embedded credentials, a non-default port, or a disallowed address, can have a persisted failed scan row.

## Target and network validation flow

Only HTTP and HTTPS are allowed, with the standard port for the chosen scheme. Hostnames are looked up for all address records. Empty or invalid results fail, and one restricted result rejects the entire target. The resolved set is checked for IPv4/IPv6 private, loopback, link-local, multicast, and reserved ranges, including IPv4-mapped IPv6. The connection's custom lookup callback returns only the selected validated address, preventing a second DNS query. HTTPS retains the original hostname for SNI and certificate verification.

The scanner's overall deadline includes DNS validation and HTTP retrieval. A timed-out DNS promise cannot advance into the HTTP stage, although Node's underlying `dns.lookup()` operation is not cancellable and may finish in the background.

## Error handling

API success and error envelopes are consistent for scan endpoints. Body parse/size failures, invalid data, missing scans, upstream failures/timeouts, and unexpected errors map to safe status codes. Internal exception messages, SQL details, file paths, raw response headers, and response bodies are not returned. Health and unknown-route responses retain their separate simple JSON formats.
