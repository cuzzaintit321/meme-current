# Meme Current Architecture

## System Overview

Meme Current is a single-worker full-stack application targeting **ChatGPT Sites on Cloudflare Workers** with a single **Cloudflare R2** bucket binding (`BUCKET`). There is no external database or third-party npm runtime dependency; `worker/index.js` serves both the authenticated JSON/binary API (`/api/*`) and the single-page web UI (`GET /`).

```
+-----------------------+        HTTPS (Sites Auth)        +------------------------+
|  Browser Dashboard    | <------------------------------> |  Cloudflare Worker     |
|  (DOM-built UI, CSP)  |   GET /, GET/POST /api/*         |  worker/index.js       |
+-----------------------+                                  +-----------+------------+
                                                                       |
                    +--------------------------------------------------+------------------+
                    |                                                  |                  |
                    v                                                  v                  v
         +--------------------+                             +--------------------+  +------------------+
         | Cloudflare R2      |                             | Upstream Image CDN |  | Social Platform  |
         | Binding: BUCKET    |                             | i.redd.it          |  | APIs (HTTPS)     |
         | - items/<sha256>   |                             | preview.redd.it    |  | - oauth.reddit   |
         | - images/<sha256>  |                             | pbs.twimg.com      |  | - api.x.com      |
         +--------------------+                             | *.fbcdn.net        |  | - graph.facebook |
                                                            +--------------------+  +------------------+
```

## Components

| Path | Role |
| :--- | :--- |
| `worker/index.js` | Self-contained ESM Worker handling auth, routing, API endpoints, R2 persistence, image validation, upstream adapters, and embedded UI HTML/CSS/JS. |
| `.openai/hosting.json` | Sites deployment manifest specifying `project_id` and R2 binding `BUCKET`. |
| `scripts/build.sh` | Copies `worker/index.js` to `dist/server/index.js` and `.openai/hosting.json` to `dist/.openai/hosting.json`. |
| `scripts/validate-artifact.mjs` | Verifies `dist/` manifest integrity, absence of `innerHTML` sinks, and valid ESM export of `default.fetch`. |
| `scripts/check.mjs` | End-to-end mock-backed API integration suite exercising all three platform adapters, retries, and ETag concurrency. |
| `tests/security.test.mjs` | Unit tests for SSRF/URL validation, image magic-byte verification, ID checks, text sanitization, and rate limiting. |
| `tests/worker.test.mjs` | Integration tests for routing, CSP hashes, XSS elimination, HTTP methods, body caps, caching, and error sanitization. |

## Data Model (R2 Bucket `BUCKET`)

- **`items/<sha256>`**: JSON record keyed by the SHA-256 hex digest of the canonical HTTPS image URL (providing exact-URL deduplication).
  - Fields: `id`, `title`, `caption`, `url`, `image`, `source` (`Manual` | `Reddit` | `X` | `Facebook`), `author`, `score`, `comments`, `created`, `status` (`inbox` | `approved` | `archived`), `rights` (boolean), `added`, and `deliveries` (per-channel delivery status map).
- **`images/<sha256>`**: Cached raw image bytes (`image/jpeg`, `image/png`, `image/webp`, or `image/gif`) validated by binary magic bytes and capped at 8,000,000 bytes, with `httpMetadata.contentType` and `customMetadata.ext`.

## API Surface

All `/api/*` routes require `oai-authenticated-user-id`. All `POST` routes require `Origin` to match the Worker's origin and enforce a 20,000-byte JSON body cap.

| Method & Path | Purpose |
| :--- | :--- |
| `GET /` | Serves the HTML workspace with SHA-256 `Content-Security-Policy` headers. |
| `GET /api/state` | Lists stored items (bounded pages/concurrency) and boolean channel configuration status. |
| `GET /api/download/<id>` | Downloads (from R2 cache or allowlisted upstream CDN), verifies magic bytes, caches, and returns the image attachment. |
| `POST /api/discover` | Fetches up to 30 image posts from Reddit, X, or Facebook Page and inserts new items. |
| `POST /api/import` | Validates and stores a manually submitted HTTPS meme record. |
| `POST /api/update` | Optimistically updates `caption`, `rights`, and `status` (`approved` requires `rights: true`). |
| `POST /api/publish` | Acquires an optimistic R2 `sending` lock via ETag, verifies JPG/PNG bytes and channel size cap, uploads media, publishes post, and records delivery outcome. |

## Reliability & Publishing Safety

1. **Optimistic Concurrency**: `updateItem` and `publishItem` use R2 `onlyIf: { etagMatches }` / `{ etagDoesNotMatch: '*' }` so concurrent requests cannot overwrite updates or double-post to a channel.
2. **Duplicate-Delivery Protection**: Before uploading, `publishItem` sets `deliveries[channel].status = 'sending'`. Pre-submission upload failures mark `upload failed` (retryable); post-submission failures mark `check required` (locked against automatic retry to prevent duplicate posts).
3. **Momentum Heuristic**: Ranked client-side via `(score + 2 * comments) / ((ageHours + 2) ^ 1.3)`.

## Security Architecture

- **XSS & DOM Isolation**: Zero `innerHTML` usage; UI is constructed with `document.createElement` and `textContent`. External links pass `safeHref()` and open with `rel="noopener noreferrer"`.
- **Strict CSP**: Styles and scripts are static blocks hashed with SHA-256 at runtime (`script-src 'sha256-...'`, `style-src 'sha256-...'`, `default-src 'none'`).
- **SSRF & Content Spoofing Defense**: Blocks non-HTTPS schemes, credentials, custom ports, private/loopback/link-local/metadata IPs, and non-allowlisted CDNs. Enforces binary signature verification on every image fetch and cache read.
- **Per-Isolate Rate Limiting**: Sliding-window limits protect discovery, publishing, downloads, reads, and writes from burst abuse within each Worker isolate.
