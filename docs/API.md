# SecureTrace API Reference

The API is served by the same Express application as the dashboard. All endpoints below are same-origin and use the `/api` prefix. Successful scan API responses use `{ "success": true, "data": ... }`; scan API errors use `{ "success": false, "error": ... }`. The health route and unmatched-route response are exceptions described below. Internal exception details are not returned.

## `GET /api/health`

Returns `200` when the process can answer an HTTP request:

```json
{
  "status": "healthy",
  "application": "SecureTrace"
}
```

This is a basic process health response; it is not a database readiness check.

## `POST /api/scans`

Validates, executes, and persists one passive website scan. The JSON parser accepts bodies up to 16 KiB.

### Request

```json
{
  "target": "https://example.test",
  "authorized": true
}
```

- `target` is required and must be a non-empty string containing a valid HTTP(S) URL allowed by scanner validation.
- `authorized` is required and must be the JSON boolean `true`.
- Additional properties are rejected.
- This attestation does not authenticate the caller or prove permission to scan the target.

### Completed scan response

Returns `201` only after scan results are persisted and the scan is completed:

```json
{
  "success": true,
  "data": {
    "scan": {
      "id": 1,
      "target": "https://example.test",
      "scan_type": "website",
      "status": "completed",
      "created_at": "2026-11-17T12:00:00.000Z",
      "completed_at": "2026-11-17T12:00:01.000Z",
      "findings": []
    }
  }
}
```

Finding objects contain `id`, `scan_id`, `rule_id`, `title`, `description`, `severity`, `evidence`, `recommendation`, `status`, `created_at`, and `updated_at`. Severities are `info`, `low`, `medium`, `high`, or `critical`; finding statuses are `open`, `in_progress`, `fixed`, or `verified`.

If scanning fails after a scan record is created, the endpoint returns an error and may include its positive integer `scan_id`; it does not report the failed scan as successful. Request rejection by rate/concurrency controls happens before scan service invocation and does not create a scan record.

## `GET /api/scans`

Returns scan history, newest first. Scan rows do not include findings.

### Query parameters

| Parameter | Default | Accepted range |
| --- | ---: | ---: |
| `limit` | `20` | Integer 1–100 |
| `offset` | `0` | Integer 0–1,000,000 |

Repeated parameters, negative values, non-integers, unsafe integers, and values outside the range return `400 INVALID_PAGINATION`. There is no total-count field. Clients can check for another page by seeing whether the current page is full.

### Response

```json
{
  "success": true,
  "data": {
    "scans": [
      {
        "id": 1,
        "target": "https://example.test",
        "scan_type": "website",
        "status": "completed",
        "created_at": "2026-11-17T12:00:00.000Z",
        "completed_at": "2026-11-17T12:00:01.000Z"
      }
    ],
    "pagination": { "limit": 20, "offset": 0 }
  }
}
```

## `GET /api/scans/:scanId`

Returns a persisted scan and its findings. `scanId` must be a positive safe integer.

```json
{
  "success": true,
  "data": {
    "scan": {
      "id": 1,
      "target": "https://example.test",
      "scan_type": "website",
      "status": "completed",
      "created_at": "2026-11-17T12:00:00.000Z",
      "completed_at": "2026-11-17T12:00:01.000Z",
      "findings": []
    }
  }
}
```

## `GET /api/scans/:scanId/findings`

Uses the same scan ID validation and returns the selected scan's persisted findings:

```json
{
  "success": true,
  "data": { "scan_id": 1, "findings": [] }
}
```

For either individual scan route, a valid but missing ID returns `404 SCAN_NOT_FOUND`; malformed IDs return `400 INVALID_SCAN_ID`.

## Error response format

```json
{
  "success": false,
  "error": {
    "code": "INVALID_TARGET",
    "message": "The target is invalid or not allowed."
  }
}
```

For failures tied to a safely persisted scan, `error.scan_id` may also be present. Messages are generic and do not expose database errors, stack traces, internal paths, raw headers, or response bodies.

| HTTP status | Codes (representative) | Meaning |
| ---: | --- | --- |
| 400 | `INVALID_REQUEST_BODY`, `UNEXPECTED_FIELDS`, `INVALID_TARGET`, `AUTHORIZATION_REQUIRED`, `UNSAFE_TARGET`, `UNSUPPORTED_PORT`, `DNS_RESOLUTION_FAILED`, `INVALID_PAGINATION`, `INVALID_SCAN_ID`, `MALFORMED_JSON` | Invalid request, malformed JSON, or target rejected during validation. |
| 404 | `SCAN_NOT_FOUND` | Scan ID is valid but no matching scan exists. |
| 413 | `PAYLOAD_TOO_LARGE` | JSON request body exceeds 16 KiB. |
| 429 | `SCAN_RATE_LIMITED`, `SCAN_CAPACITY_REACHED` | Per-client accepted request limit or process concurrency limit reached. Includes `Retry-After` in seconds. |
| 502 | `UPSTREAM_SCAN_FAILED`, `SCAN_NOT_COMPLETED` | The target request could not complete, a redirect was returned, the response was too large, or results were invalid. |
| 504 | `UPSTREAM_TIMEOUT` | DNS, network, or overall scan deadline expired. |
| 500 | `INTERNAL_ERROR` | Unexpected internal failure, including persistence failures. |

Unknown routes, including unknown API routes, use the server's separate JSON 404 format:

```json
{ "error": "Not Found", "message": "The requested route was not found." }
```

## Rate limiting

Defaults are 10 accepted scan submissions per client per 60-second fixed window and two concurrent scans per Node.js process. Configure `SCAN_REQUEST_LIMIT`, `SCAN_REQUEST_WINDOW_MS`, and `SCAN_MAX_CONCURRENT`. The per-client key is the remote socket address. `X-Forwarded-For` is not trusted by default. The limiter is in-memory and process-local; limits are not shared across workers or instances. A concurrency rejection returns a short retry interval; a request-rate rejection returns the remaining window rounded up to seconds.

## Authorization limitations

`authorized: true` is a caller attestation only. The API has no login, identity, ownership proof, or target permission registry. SSRF checks restrict destination addresses but do not establish a caller's right to scan a public website. Do not expose scan creation to untrusted users without adding authentication and authorization controls.
