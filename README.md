![Meme Current — Catch the internet’s best](assets/meme-current-cover.png)

# Meme Current

[![Validate](https://github.com/cuzzaintit321/meme-current/actions/workflows/validate.yml/badge.svg)](https://github.com/cuzzaintit321/meme-current/actions/workflows/validate.yml)

Private workspace for discovering memes, downloading verified image files, and publishing photos to X, Facebook Pages, and Reddit.

## Overview & Documentation

Meme Current runs as a single self-contained Cloudflare Worker (`worker/index.js`) backed by a Cloudflare R2 bucket (`BUCKET`) for item state and cached media.

- **Architecture & API Reference**: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- **Security Policy**: [`SECURITY.md`](SECURITY.md)
- **Contributing Guide**: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- **Changelog**: [`CHANGELOG.md`](CHANGELOG.md)

## Implemented
- Reddit hot image post discovery; X recent image search; connected Facebook Page photo discovery.
- Momentum ranking based on engagement and post age; source filters and search.
- Manual HTTPS source/image imports; exact image URL deduplication.
- Persistent R2 review queue, captions, permission confirmation (enforced client- and server-side), archive and delivery history.
- Download and cache supported platform image files (`i.redd.it`, `preview.redd.it`, `pbs.twimg.com`, `*.fbcdn.net`), verified by binary magic bytes and capped at 8 MB.
- Publish downloaded JPG and PNG files as photo posts on X and Facebook Pages and as image posts on Reddit.
- Server-only credentials, authenticated APIs, strict origin/method checks, SHA-256 CSP with zero `innerHTML` sinks, SSRF protections, optimistic ETag conditional writes, duplicate-delivery protection, and per-isolate rate limiting.

## Configure private server environment variables

See [`.env.example`](.env.example) for template keys and descriptions:

- `X_ACCESS_TOKEN`: user-context OAuth bearer token with search/read access, `tweet.write`, and `media.write`.
- `REDDIT_ACCESS_TOKEN`: OAuth token with read and submit scopes.
- `REDDIT_USER_AGENT`: registered application user agent.
- `FACEBOOK_PAGE_TOKEN`: Page token with read engagement and manage posts permissions.
- `FACEBOOK_PAGE_ID`: target Page ID.
- `FACEBOOK_API_VERSION`: optional, default `v26.0` (must match `^v\d{1,3}\.\d{1,2}$`).

Set values using Sites environment settings and redeploy. Never commit credentials. Presence of credentials is not proof of valid permissions. Provider errors are surfaced without echoing secrets.

## Scope and limitations
No automatic OAuth setup or token refresh. No unattended scans or scheduled posting. Photo uploads accept JPG and PNG from supported source hosts. The file limits are 5 MB for X, 4 MB for Facebook Pages, and 8 MB for Reddit in this app. Subreddit rules can require flair or block image posts. Reddit image submissions may need time to appear. Facebook discovery reads only the connected Page. No live platform requests can be tested until accounts are configured. Momentum is a heuristic, not measured growth; engagement counts are snapshots. Deduplication uses exact image URLs, not perceptual hashing. Cached files remain available if a source image expires. Upload failures can be retried. If post delivery is uncertain, check the destination before submitting again. Keep this Site owner-private: records and credentials are shared within this workspace.

## Development & Verification

Requires **Node.js 22+** (CI runs Node 24) with zero external npm dependencies:

```bash
npm run lint        # Syntax check across worker, scripts, and tests
bash -n scripts/*.sh
npm test            # Mock-backed end-to-end checks + unit/integration suite
node --test         # Runs tests/*.test.mjs directly
npm run build       # Builds Worker bundle to dist/
npm run validate    # Validates dist/ manifest, static safety, and ESM exports
```

Worker entry point: `worker/index.js`. Persistent storage: `BUCKET` R2 binding.

## Deployment notes
This version targets ChatGPT Sites on Cloudflare Workers with an R2 binding named `BUCKET`. It relies on Sites authentication headers; it is not a standalone Docker or Node server. The public repository contains application source only. The deployed workspace remains private. When deploying a separate copy, replace the Site project ID through the Sites registration workflow. The `.env.example` file documents configuration names; the Worker does not load that file automatically.

## Commercial Licensing

Original proprietary material is reserved to Jason Paul Edwards. Commercial use, redistribution, resale and white-label licensing require prior written authorization and agreed licensing fees, except where existing licenses, applicable law or GitHub terms permit otherwise. Third-party materials retain their respective licenses.

For pricing and licensing inquiries, visit [jasonpauledwards.com](https://jasonpauledwards.com/). See [LICENSE](LICENSE) for applicable terms.
