# Contributing to Meme Current

Thank you for your interest in contributing to **Meme Current**. Please note that this repository contains proprietary material; see [LICENSE](LICENSE) before submitting or reusing code.

## Prerequisites

- **Node.js** 22 or 24 (ES modules and built-in `node --test` runner)
- **Bash** and **ShellCheck** (for validating `scripts/build.sh`)

No external `npm` runtime dependencies are required; the Worker (`worker/index.js`) must remain a self-contained single-file ESM module compatible with `scripts/build.sh` and `scripts/validate-artifact.mjs`.

## Local Development Workflow

1. Create a feature branch from `main`.
2. Inspect `.env.example` for supported server environment variable names (do not commit `.env` or `.dev.vars`).
3. Run all verification checks before committing:

```bash
npm run lint
bash -n scripts/*.sh
npm test
node --test
npm run build
npm run validate
```

If you run `npm run build`, the git-ignored `dist/` directory is generated and checked by `npm run validate`. Clean up `dist/` afterwards if desired (`rm -rf dist`).

## Coding & Security Standards

- **No `innerHTML` or inline scripts/styles**: Use safe DOM node helpers (`textContent`, `replaceChildren`, `addEventListener`) so the strict SHA-256 `Content-Security-Policy` remains intact.
- **No external runtime imports in `worker/index.js`**: Keep the bundle self-contained so `scripts/build.sh` produces a valid single-file Cloudflare Worker artifact.
- **Validate all untrusted inputs**: Enforce strict URL validation (`isValidPublicHttpsUrl`), item ID format checks (`^[a-f0-9]{64}$`), HTTP method guards, and image magic-byte checks.
- **Never log or echo secrets**: Upstream errors must not leak tokens, headers, or stack traces.
- **Test all changes**: Add unit and integration tests in `tests/` using `node:test` and `node:assert/strict` (and keep `scripts/check.mjs` passing).

## Pull Request Checklist

- [ ] `npm run lint`, `bash -n scripts/*.sh`, `npm test`, `node --test`, `npm run build`, and `npm run validate` all pass.
- [ ] No secrets, tokens, or temporary `dist/` artifacts are tracked in git.
- [ ] Documentation (`README.md`, `docs/ARCHITECTURE.md`, `CHANGELOG.md`) is updated if behavior or configuration changed.
