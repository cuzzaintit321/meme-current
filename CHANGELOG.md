# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Security
- Eliminated all `innerHTML` sinks and inline HTML event/style attributes in `worker/index.js`, replacing them with safe DOM builders (`textContent`, `replaceChildren`, `addEventListener`) and client-side HTTPS URL validation (`safeHref`).
- Added strict SHA-256 `Content-Security-Policy` (`default-src 'none'`, no `'unsafe-inline'`), `X-Frame-Options: DENY`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, and `Cross-Origin-Resource-Policy` headers.
- Hardened URL and SSRF validation (`isValidPublicHttpsUrl`, `isIpOrReservedHost`, `isAllowedImageHost`) to block loopback, private, link-local, metadata, IPv6, obfuscated IPv4, userinfo, and custom-port URLs.
- Enforced magic-byte signature verification for JPEG, PNG, WebP, and GIF images during download, caching, and R2 cache reads (`verifyImageSignature`).
- Enforced streaming 20,000-byte JSON body cap (regardless of `Content-Length`), prototype-pollution key rejection, strict 64-character SHA-256 item ID validation, HTTP method enforcement (`405`), `FACEBOOK_API_VERSION` validation, and server-side rights confirmation before approval.
- Added best-effort per-isolate rate limiting (`429 Too many requests`) and sanitized unexpected internal errors to generic `500` responses without leaking internal details.

### Added
- Comprehensive `node --test` unit and integration suite in `tests/security.test.mjs` and `tests/worker.test.mjs`.
- Documentation suite: `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `docs/ARCHITECTURE.md`, and expanded `.env.example` comments.
- Accessibility and metadata improvements in the UI (`skip-link`, `:focus-visible`, `prefers-reduced-motion`, `<label for>` associations, `aria-current`, `noindex` metadata).
- Enhanced `.github/workflows/validate.yml` with JS syntax linting (`npm run lint`), shell checks (`bash -n`, `shellcheck`), `node --test`, and artifact validation.

## [1.0.0] - 2026-12-14

### Added
- Initial Cloudflare Worker + R2 workspace (`worker/index.js`), hosting manifest (`.openai/hosting.json`), `.env.example`, build script (`scripts/build.sh`), mock-backed integration test (`scripts/check.mjs`), and artifact validator (`scripts/validate-artifact.mjs`).
- Discovery adapters for Reddit, X, and Facebook Pages, momentum ranking, R2 item persistence and image caching (8 MB cap), native JPG/PNG publishing, ETag duplicate-delivery protection, and GitHub Actions validation workflow (`.github/workflows/validate.yml`).
- Proprietary copyright and licensing terms (`LICENSE`) and cover banner (`assets/meme-current-cover.png`).
