# SecureTrace Security Notes

This document describes protections present in the implementation and their limits. It is not a penetration-test report or a guarantee of security in every environment.

## URL validation and SSRF controls

The scanner accepts only HTTP and HTTPS URLs, rejects embedded username/password credentials, rejects localhost names, and allows only the standard port for the URL scheme. URL paths and query strings may be requested; URL fragments are removed before the request. The scan database stores only the target origin, without path, query, fragment, or credentials.

The production-mode validator rejects loopback and restricted IPv4/IPv6 addresses, including private, link-local, multicast, reserved, unspecified, and IPv4-mapped IPv6 ranges. Hostnames are resolved with all addresses requested. Empty or malformed answers are rejected, and if any result is prohibited the entire target is rejected. Direct IP targets are checked as well.

These checks reduce SSRF risk but do not provide a target allowlist or network-level egress policy. The server can make a request to allowed public destinations. Deployments with a fixed target set should add an explicit allowlist and network egress controls.

## DNS rebinding and timeout behavior

After validation, the HTTP client uses a custom lookup callback that returns the selected validated address. It does not perform a second DNS lookup for the connection. For HTTPS hostnames, the original host is retained for SNI and certificate hostname verification; certificate validation remains enabled. Direct HTTPS IP targets receive normal certificate IP validation.

DNS validation has a five-second ceiling and is included in the configurable overall scan deadline (`SCAN_DEADLINE_MS`, default 10 seconds). A late DNS result cannot proceed to the HTTP stage once the deadline has expired. Node's `dns.lookup()` does not offer cancellation of the operating-system resolver operation, so a lookup may finish in the background after the scan has timed out.

## HTTP client safeguards

- One `GET` request is made per scan.
- Redirect responses are rejected; no second destination is contacted.
- The request timeout defaults to five seconds and is capped by the remaining overall scan deadline.
- Responses are limited to 1 MiB; a too-large declared length is rejected early and streamed responses are aborted after the cap.
- Request headers and response header size are bounded by the HTTP client configuration.
- The scanner analyzes selected headers and does not return or persist the response body or full cookie values. Findings may include limited evidence such as a sanitized software disclosure header or a cookie-attribute observation.

Scanning is passive in that it sends no exploit payloads, but it still contacts the selected host and reads its response. Only scan systems for which permission has been obtained.

## Rate limits and availability

By default, a client can submit 10 accepted scans per 60-second fixed window, and the process permits two concurrent scans. Configure these with `SCAN_REQUEST_LIMIT`, `SCAN_REQUEST_WINDOW_MS`, and `SCAN_MAX_CONCURRENT`. Excess requests receive `429` and `Retry-After`. Rejected requests do not call the scan service or create database records; acquired concurrency permits are released in a `finally` block.

The limiter is in-memory, process-local, and not shared across Node workers or multiple instances. It keys clients by the remote socket address and does not trust `X-Forwarded-For` by default. Behind a reverse proxy, requests may therefore share the proxy address unless the deployment deliberately configures and verifies a trusted-proxy design. Use a shared/proxy-level limiter for multi-process deployments. The JSON parser also limits request bodies to 16 KiB. Helmet is enabled with its standard configuration.

## SQLite storage

The default database is `data/securetrace.db`. On POSIX systems the application enforces mode `0700` on its default data directory and `0600` on the database file, including when reopening it. Symlink paths and database hard links are rejected. A custom database directory must already have owner-only permissions. Foreign-key enforcement is enabled on every opened connection; schema checks, indexes, and cascading deletes protect consistency.

POSIX mode bits do not configure Windows ACLs. The application does not encrypt the database or backups. Protect the host filesystem, backups, and any copied database files. Git ignore rules for SQLite files and sidecars do not replace filesystem access controls.

## Authentication and authorization limitations

SecureTrace has no authentication, user accounts, sessions, identity checks, target ownership proof, or server-side permission registry. The browser checkbox and JSON value `authorized: true` are caller self-attestation only. Rate limiting and SSRF validation do not identify the caller or prove that the caller may scan a public website.

The scan limiter is an availability control, not authentication. Do not make this application publicly accessible without adding authentication, authorization for each target, a trusted deployment boundary, and operational monitoring.

## Runtime and deployment configuration

The application reads validated integer settings from the process environment. It does not load `.env` files even though `dotenv` is present in the dependency manifest. Configure `PORT`, `SCAN_REQUEST_LIMIT`, `SCAN_REQUEST_WINDOW_MS`, `SCAN_MAX_CONCURRENT`, and `SCAN_DEADLINE_MS` using the service manager, container, or hosting platform. No credentials or secrets are required by the current app.

For a local academic demo, keep access limited to a trusted machine/network. A broader deployment should use TLS at its public boundary, network access and egress controls, identity and authorization, shared rate limiting, secure storage/backups, monitoring, and data retention rules. Review configuration and dependency audit results before deployment.

No external website scans or penetration tests are claimed as part of this project documentation.
