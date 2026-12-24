# Security Policy

## Scope

Meme Current is a private, single-owner Cloudflare Worker and R2 application designed to run behind ChatGPT Sites authentication.

## Implemented Security Controls

- **Authentication & CSRF Protection**: All `/api/*` endpoints require a non-empty `oai-authenticated-user-id` request header. State-changing endpoints (`POST`) strictly validate that the `Origin` header matches the request origin and enforce HTTP method constraints (`405 Method Not Allowed`).
- **Content Security Policy & Zero `innerHTML`**: The embedded web client is built strictly via safe DOM element constructors (`document.createElement`, `textContent`, `addEventListener`) with zero `innerHTML` sinks or inline event attributes. HTML responses enforce a strict `Content-Security-Policy` using SHA-256 hashes for the static `<style>` and `<script>` blocks (`default-src 'none'`, `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'none'`), alongside `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, and `Cross-Origin-Resource-Policy`.
- **SSRF Prevention & Host Allowlisting**: External URLs are validated to require `https:` without userinfo or custom ports, rejecting IPv4/IPv6 literals, obfuscated numeric IPs, loopback addresses, private/link-local ranges, and internal/metadata hostnames. Image downloads and uploads are restricted to allowlisted Reddit (`i.redd.it`, `preview.redd.it`), X (`pbs.twimg.com`), and Facebook (`*.fbcdn.net`) CDN domains, with `redirect: 'error'` and strict request timeouts.
- **Image Magic-Byte & Size Verification**: Downloaded and cached media are validated against binary file signatures (JPEG, PNG, WebP, GIF) and capped at 8 MB via streaming byte limits. Publishing enforces platform limits (5 MB X, 4 MB Facebook, 8 MB Reddit) and requires JPG or PNG signatures.
- **Input, Body, & Concurrency Safeguards**: Request JSON payloads are size-capped at 20,000 bytes (stream-enforced regardless of `Content-Length`), checked against prototype-pollution keys (`__proto__`, `constructor`, `prototype`), and validated for strict 64-character SHA-256 item IDs. R2 updates use optimistic ETag locking (`onlyIf`) to prevent duplicate deliveries.
- **Secret Hygiene & Error Sanitization**: Platform credentials (`X_ACCESS_TOKEN`, `REDDIT_ACCESS_TOKEN`, `FACEBOOK_PAGE_TOKEN`) live only in server environment bindings and are never returned to the client or echoed in error responses. Unexpected server failures return a generic `500 Internal server error.` payload without stack traces.

## Credential Handling Guidance

- Store platform tokens exclusively in private server environment bindings; never commit `.env` or `.dev.vars` files.
- Rotate tokens immediately if exposure is suspected, and grant only the minimum required OAuth scopes.
- Keep the deployed Site owner-private; all authenticated users within the workspace share the configured R2 bucket and credentials.

## Reporting a Vulnerability

If you discover a security vulnerability in Meme Current:

1. **Do not** open a public GitHub issue with exploit details or sensitive information.
2. Report findings privately via GitHub Security Advisories for `cuzzaintit321/meme-current` or contact the maintainer through [jasonpauledwards.com](https://jasonpauledwards.com/).
3. Include a clear description of the affected file/endpoint, reproduction steps, and potential impact.
