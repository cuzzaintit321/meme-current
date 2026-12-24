import { afterEach, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import vm from 'node:vm';
import worker, { resetRateLimitsForTest } from '../worker/index.js';

class MockBucket {
  constructor() {
    this.map = new Map();
    this.throwOnList = false;
  }

  async get(key) {
    const obj = this.map.get(key);
    if (!obj) return null;
    return {
      ...obj,
      json: async () => JSON.parse(typeof obj.body === 'string' ? obj.body : new TextDecoder().decode(obj.body)),
    };
  }

  async put(key, body, options = {}) {
    const old = this.map.get(key);
    if (options.onlyIf?.etagDoesNotMatch === '*' && old) return null;
    if (options.onlyIf?.etagMatches && old?.etag !== options.onlyIf.etagMatches) return null;
    const size = typeof body === 'string' ? Buffer.byteLength(body) : body.byteLength;
    const obj = {
      body,
      size,
      etag: crypto.randomUUID(),
      ...options,
    };
    this.map.set(key, obj);
    return obj;
  }

  async list({ prefix }) {
    if (this.throwOnList) {
      throw new Error('SECRET_INTERNAL_R2_CONNECTION_STRING=postgres://admin:pass@internal');
    }
    const objects = [...this.map.keys()]
      .filter(key => key.startsWith(prefix))
      .map(key => ({ key }));
    return { objects, truncated: false };
  }
}

const ORIGIN = 'https://app.example';
const REAL_FETCH = globalThis.fetch;

const SAMPLE_JPEG = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46]);
const SAMPLE_PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00]);
const SAMPLE_WEBP = Buffer.from([
  0x52, 0x49, 0x46, 0x46, 0x24, 0x00, 0x00, 0x00,
  0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38, 0x20,
]);
const SAMPLE_GIF = Buffer.from('GIF89a\x01\x00\x01\x00\x00\x00\x00;', 'binary');

function makeEnv(extra = {}) {
  return {
    BUCKET: new MockBucket(),
    ...extra,
  };
}

function apiRequest(path, { method, body, rawBody, headers = {}, auth = true } = {}) {
  const reqMethod = method ?? (body !== undefined || rawBody !== undefined ? 'POST' : 'GET');
  const reqHeaders = {
    ...(auth ? { 'oai-authenticated-user-id': 'owner-1' } : {}),
    ...(reqMethod !== 'GET' ? { Origin: ORIGIN, 'Content-Type': 'application/json' } : {}),
    ...headers,
  };
  const payload = rawBody !== undefined ? rawBody : body !== undefined ? JSON.stringify(body) : undefined;
  return new Request(`${ORIGIN}/api/${path}`, {
    method: reqMethod,
    headers: reqHeaders,
    ...(payload !== undefined ? { body: payload } : {}),
  });
}

async function callJson(env, path, opts = {}) {
  const response = await worker.fetch(apiRequest(path, opts), env);
  const data = await response.json();
  return { status: response.status, headers: response.headers, data };
}

describe('Worker routing, authentication, headers, and HTML XSS elimination', () => {
  beforeEach(() => {
    resetRateLimitsForTest();
  });

  afterEach(() => {
    globalThis.fetch = REAL_FETCH;
    resetRateLimitsForTest();
  });

  it('serves UI HTML with strict SHA-256 CSP, security headers, accessibility, and zero unsafe DOM sinks', async () => {
    const env = makeEnv();
    const res = await worker.fetch(new Request(ORIGIN), env);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('Content-Type'), 'text/html; charset=utf-8');
    assert.equal(res.headers.get('X-Content-Type-Options'), 'nosniff');
    assert.equal(res.headers.get('X-Frame-Options'), 'DENY');
    assert.equal(res.headers.get('Referrer-Policy'), 'no-referrer');
    assert.equal(res.headers.get('Cross-Origin-Opener-Policy'), 'same-origin');
    assert.equal(res.headers.get('Cross-Origin-Resource-Policy'), 'same-origin');
    assert.ok(res.headers.get('Permissions-Policy')?.includes('camera=()'));

    const csp = res.headers.get('Content-Security-Policy');
    assert.ok(csp, 'Content-Security-Policy header must be present');
    assert.ok(!csp.includes("'unsafe-inline'"), 'CSP must not allow unsafe-inline');
    assert.ok(!csp.includes("'unsafe-eval'"), 'CSP must not allow unsafe-eval');
    assert.ok(csp.includes("default-src 'none'"));
    assert.ok(csp.includes("frame-ancestors 'none'"));
    assert.ok(csp.includes("object-src 'none'"));
    assert.ok(csp.includes("base-uri 'none'"));

    const html = await res.text();
    const styleContent = html.split('<style>')[1].split('</style>')[0];
    const scriptContent = html.split('<script>')[1].split('</script>')[0];
    const expectedStyleHash = crypto.createHash('sha256').update(styleContent).digest('base64');
    const expectedScriptHash = crypto.createHash('sha256').update(scriptContent).digest('base64');

    assert.ok(csp.includes(`style-src 'sha256-${expectedStyleHash}'`), 'CSP style hash must match <style>');
    assert.ok(csp.includes(`script-src 'sha256-${expectedScriptHash}'`), 'CSP script hash must match <script>');

    // Zero dangerous DOM sinks or inline HTML attributes
    assert.equal(/innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(/.test(html), false);
    assert.equal(/\son(?:click|load|error|input|change|submit)=/i.test(html), false);
    assert.equal(/\sstyle="/i.test(html), false);

    // Accessibility & SEO checks
    assert.ok(html.includes('class="skip-link" href="#main-content"'));
    assert.ok(html.includes(':focus-visible'));
    assert.ok(html.includes('prefers-reduced-motion'));
    assert.ok(html.includes('<meta name="description"'));
    assert.ok(html.includes('<meta name="robots" content="noindex, nofollow">'));
    assert.ok(html.includes('aria-label="Primary navigation"'));
    assert.ok(html.includes('aria-labelledby="modal-title"'));
    assert.ok(html.includes('aria-live="polite"'));

    // Verify client safeHref function extracted from script blocks dangerous URLs
    const safeHrefMatch = scriptContent.match(/const safeHref = [\s\S]*?\n\};/);
    assert.ok(safeHrefMatch, 'safeHref helper must exist in client script');
    const context = { URL };
    vm.runInNewContext(`${safeHrefMatch[0]}; this.safeHref = safeHref;`, context);
    assert.equal(context.safeHref('javascript:alert(1)'), '');
    assert.equal(context.safeHref('data:text/html,<script>alert(1)</script>'), '');
    assert.equal(context.safeHref('vbscript:msgbox(1)'), '');
    assert.equal(context.safeHref('http://i.redd.it/a.jpg'), '');
    assert.equal(context.safeHref('https://user@i.redd.it/a.jpg'), '');
    assert.equal(context.safeHref('https://localhost/a.jpg'), '');
    assert.equal(context.safeHref('https://i.redd.it/a.jpg'), 'https://i.redd.it/a.jpg');
  });

  it('enforces HTTP methods, auth, origin, and missing storage handling', async () => {
    const env = makeEnv();

    // Unauthenticated & whitespace auth rejected
    assert.equal((await callJson(env, 'state', { auth: false })).status, 401);
    assert.equal((await callJson(env, 'state', { headers: { 'oai-authenticated-user-id': '   ' } })).status, 401);

    // Cross-origin & missing origin rejected on POST
    assert.equal(
      (await callJson(env, 'import', { body: {}, headers: { Origin: 'https://evil.example' } })).status,
      403,
    );
    const noOriginReq = new Request(`${ORIGIN}/api/import`, {
      method: 'POST',
      headers: { 'oai-authenticated-user-id': 'owner-1', 'Content-Type': 'application/json' },
      body: JSON.stringify({}),
    });
    assert.equal((await worker.fetch(noOriginReq, env)).status, 403);

    // Missing BUCKET returns 503
    assert.equal((await callJson({}, 'state')).status, 503);

    // HTTP method enforcement
    assert.equal((await callJson(env, 'state', { method: 'POST', body: {} })).status, 405);
    assert.equal((await callJson(env, `download/${'a'.repeat(64)}`, { method: 'POST', body: {} })).status, 405);
    assert.equal((await callJson(env, 'import', { method: 'GET' })).status, 405);
    assert.equal((await callJson(env, 'discover', { method: 'GET' })).status, 405);
    assert.equal((await callJson(env, 'publish', { method: 'GET' })).status, 405);
    assert.equal((await callJson(env, 'update', { method: 'GET' })).status, 405);

    const postRoot = await worker.fetch(new Request(ORIGIN, { method: 'POST' }), env);
    assert.equal(postRoot.status, 405);

    const headRoot = await worker.fetch(new Request(ORIGIN, { method: 'HEAD' }), env);
    assert.equal(headRoot.status, 200);
    assert.equal(await headRoot.text(), '');

    assert.equal((await callJson(env, 'nonexistent')).status, 404);
  });
});

describe('Input validation, path traversal, body limits, and SSRF protection', () => {
  beforeEach(() => {
    resetRateLimitsForTest();
  });

  afterEach(() => {
    globalThis.fetch = REAL_FETCH;
    resetRateLimitsForTest();
  });

  it('rejects invalid item IDs and path traversal attempts on download, update, and publish', async () => {
    const env = makeEnv();
    assert.equal((await callJson(env, 'download')).status, 400);
    assert.equal((await callJson(env, 'download/')).status, 400);
    assert.equal((await callJson(env, 'download/missing')).status, 400);
    assert.equal((await callJson(env, 'download/..%2fimages%2fabc')).status, 400);
    assert.equal((await callJson(env, `download/${'a'.repeat(64)}/extra`)).status, 400);

    assert.equal((await callJson(env, 'update', { body: { id: '../images/secret', rights: true } })).status, 400);
    assert.equal((await callJson(env, 'publish', { body: { id: 'not-a-hex-id', channel: 'x' } })).status, 400);
  });

  it('enforces body size cap even without Content-Length and blocks prototype pollution', async () => {
    const env = makeEnv();
    const largeChunked = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode(JSON.stringify({ title: 'x'.repeat(21_000) })));
        controller.close();
      },
    });
    const oversizedReq = new Request(`${ORIGIN}/api/import`, {
      method: 'POST',
      headers: {
        'oai-authenticated-user-id': 'owner-1',
        Origin: ORIGIN,
        'Content-Type': 'application/json',
      },
      body: largeChunked,
      duplex: 'half',
    });
    const oversizedRes = await worker.fetch(oversizedReq, env);
    assert.equal(oversizedRes.status, 413);

    // Invalid JSON and non-plain-object JSON rejected
    assert.equal((await callJson(env, 'import', { rawBody: '{invalid-json' })).status, 400);
    assert.equal((await callJson(env, 'import', { rawBody: '[]' })).status, 400);
    assert.equal((await callJson(env, 'import', { rawBody: 'null' })).status, 400);

    // Prototype pollution keys rejected
    assert.equal(
      (await callJson(env, 'import', { rawBody: '{"__proto__":{"polluted":true},"title":"t","url":"https://www.reddit.com/r/a/1","image":"https://i.redd.it/a.jpg"}' })).status,
      400,
    );
    assert.equal(
      (await callJson(env, 'import', { rawBody: '{"constructor":{"prototype":{}}}' })).status,
      400,
    );
  });

  it('blocks SSRF URLs on import and prevents approving without rights confirmation', async () => {
    const env = makeEnv();
    const badImages = [
      'https://127.0.0.1/a.jpg',
      'https://169.254.169.254/latest/meta-data/',
      'https://localhost/a.jpg',
      'https://[::1]/a.jpg',
      'https://user:pass@i.redd.it/a.jpg',
      'https://i.redd.it:8443/a.jpg',
      'http://i.redd.it/a.jpg',
      'javascript:alert(1)',
    ];
    for (const image of badImages) {
      const res = await callJson(env, 'import', {
        body: {
          title: 'Bad target',
          url: 'https://www.reddit.com/r/memes/1',
          image,
        },
      });
      assert.equal(res.status, 400, `Expected 400 for image URL ${image}`);
    }

    // Blank title rejected
    assert.equal(
      (await callJson(env, 'import', {
        body: {
          title: '   ',
          url: 'https://www.reddit.com/r/memes/1',
          image: 'https://i.redd.it/good.jpg',
        },
      })).status,
      400,
    );

    // Valid import succeeds
    const ok = await callJson(env, 'import', {
      body: {
        title: 'Clean meme',
        url: 'https://www.reddit.com/r/memes/1',
        image: 'https://i.redd.it/good.jpg',
      },
    });
    assert.equal(ok.status, 200);
    assert.equal(ok.data.added, true);

    const { items } = (await callJson(env, 'state')).data;
    const id = items[0].id;

    // Server-side update enforces rights=true for status=approved
    const badApprove = await callJson(env, 'update', { body: { id, status: 'approved', rights: false } });
    assert.equal(badApprove.status, 400);

    const badStatus = await callJson(env, 'update', { body: { id, status: 'deleted' } });
    assert.equal(badStatus.status, 400);
  });
});

describe('Image validation, discovery resilience, error sanitization, and rate limits', () => {
  beforeEach(() => {
    resetRateLimitsForTest();
  });

  afterEach(() => {
    globalThis.fetch = REAL_FETCH;
    resetRateLimitsForTest();
  });

  it('rejects non-allowlisted download hosts and spoofed image magic bytes without caching', async () => {
    const env = makeEnv();

    // Non-allowlisted public host
    await callJson(env, 'import', {
      body: {
        title: 'External host',
        url: 'https://example.com/post',
        image: 'https://example.com/meme.jpg',
      },
    });
    // Spoofed JPEG from allowlisted host
    await callJson(env, 'import', {
      body: {
        title: 'Spoofed JPEG',
        url: 'https://www.reddit.com/r/test/1',
        image: 'https://i.redd.it/spoof.jpg',
      },
    });

    const items = (await callJson(env, 'state')).data.items;
    const externalItem = items.find(i => i.image === 'https://example.com/meme.jpg');
    const spoofItem = items.find(i => i.image === 'https://i.redd.it/spoof.jpg');

    let fetched = 0;
    globalThis.fetch = async () => {
      fetched += 1;
      return new Response('<html>not a jpeg</html>', {
        headers: { 'Content-Type': 'image/jpeg' },
      });
    };

    const externalRes = await callJson(env, `download/${externalItem.id}`);
    assert.equal(externalRes.status, 400);
    assert.equal(fetched, 0, 'Must never fetch from non-allowlisted image host');

    const spoofRes = await callJson(env, `download/${spoofItem.id}`);
    assert.equal(spoofRes.status, 400);
    assert.equal(await env.BUCKET.get(`images/${spoofItem.id}`), null, 'Spoofed image must not be cached');
  });

  it('supports WebP/GIF downloads with magic bytes while blocking non-JPG/PNG publishing', async () => {
    const env = makeEnv({ X_ACCESS_TOKEN: 'secret-x-token' });
    await callJson(env, 'import', {
      body: {
        title: 'WebP meme',
        url: 'https://www.reddit.com/r/test/webp',
        image: 'https://i.redd.it/anim.webp',
      },
    });
    await callJson(env, 'import', {
      body: {
        title: 'GIF meme',
        url: 'https://www.reddit.com/r/test/gif',
        image: 'https://i.redd.it/anim.gif',
      },
    });

    const items = (await callJson(env, 'state')).data.items;
    const webpItem = items.find(i => i.image.endsWith('.webp'));
    const gifItem = items.find(i => i.image.endsWith('.gif'));

    await callJson(env, 'update', { body: { id: webpItem.id, rights: true, status: 'approved' } });

    globalThis.fetch = async url => {
      if (String(url).endsWith('.webp')) {
        return new Response(SAMPLE_WEBP, { headers: { 'Content-Type': 'image/webp' } });
      }
      return new Response(SAMPLE_GIF, { headers: { 'Content-Type': 'image/gif' } });
    };

    const webpRes = await worker.fetch(apiRequest(`download/${webpItem.id}`), env);
    assert.equal(webpRes.status, 200);
    assert.equal(webpRes.headers.get('Content-Type'), 'image/webp');
    assert.deepEqual(Buffer.from(await webpRes.arrayBuffer()), SAMPLE_WEBP);

    const gifRes = await worker.fetch(apiRequest(`download/${gifItem.id}`), env);
    assert.equal(gifRes.status, 200);
    assert.equal(gifRes.headers.get('Content-Type'), 'image/gif');

    // Publishing WebP to X must fail cleanly because X/FB/Reddit photo upload requires JPG/PNG
    const pubWebp = await callJson(env, 'publish', { body: { id: webpItem.id, channel: 'x' } });
    assert.equal(pubWebp.status, 400);
    assert.match(pubWebp.data.error, /JPG or PNG/);
  });

  it('enforces streaming 8 MB download cap and channel-specific publish limits', async () => {
    const env = makeEnv({ FACEBOOK_PAGE_TOKEN: 'fb-secret', FACEBOOK_PAGE_ID: '123' });
    await callJson(env, 'import', {
      body: {
        title: 'Large JPG',
        url: 'https://www.reddit.com/r/test/large',
        image: 'https://i.redd.it/large.jpg',
      },
    });
    await callJson(env, 'import', {
      body: {
        title: 'Huge JPG',
        url: 'https://www.reddit.com/r/test/huge',
        image: 'https://i.redd.it/huge.jpg',
      },
    });

    const items = (await callJson(env, 'state')).data.items;
    const largeItem = items.find(i => i.image.endsWith('/large.jpg'));
    const hugeItem = items.find(i => i.image.endsWith('/huge.jpg'));
    await callJson(env, 'update', { body: { id: largeItem.id, rights: true, status: 'approved' } });

    const fiveMbJpg = Buffer.concat([SAMPLE_JPEG, Buffer.alloc(4_500_000)]);
    const overEightMbStream = new ReadableStream({
      start(controller) {
        controller.enqueue(SAMPLE_JPEG);
        controller.enqueue(Buffer.alloc(4_500_000));
        controller.enqueue(Buffer.alloc(4_500_000));
        controller.close();
      },
    });

    globalThis.fetch = async url => {
      if (String(url).endsWith('/huge.jpg')) {
        // Deliberately omit Content-Length to verify streaming byte cap
        return new Response(overEightMbStream, { headers: { 'Content-Type': 'image/jpeg' } });
      }
      return new Response(fiveMbJpg, { headers: { 'Content-Type': 'image/jpeg' } });
    };

    const hugeRes = await callJson(env, `download/${hugeItem.id}`);
    assert.equal(hugeRes.status, 400);
    assert.match(hugeRes.data.error, /8 MB/);

    // 4.5 MB JPG is allowed to download/cache, but exceeds Facebook's 4 MB publish limit
    const fbPub = await callJson(env, 'publish', { body: { id: largeItem.id, channel: 'facebook' } });
    assert.equal(fbPub.status, 400);
    assert.match(fbPub.data.error, /4 MB/);
  });

  it('handles discovery safely without leaking credentials or crashing on sparse upstream payloads', async () => {
    const env = makeEnv({
      X_ACCESS_TOKEN: 'super-secret-x-token',
      REDDIT_ACCESS_TOKEN: 'super-secret-reddit-token',
      FACEBOOK_PAGE_TOKEN: 'super-secret-fb-token',
      FACEBOOK_PAGE_ID: '12345',
    });

    globalThis.fetch = async url => {
      const target = String(url);
      if (target.startsWith('https://api.x.com/2/tweets/search/recent')) {
        return Response.json({
          data: [
            { id: '999', text: 'Sparse tweet', attachments: { media_keys: ['m1'] }, created_at: '2026-01-01T00:00:00Z' },
            { id: 'bad-id', text: 'Invalid ID skipped', attachments: { media_keys: ['m1'] } },
          ],
          includes: {
            media: [{ media_key: 'm1', type: 'photo', url: 'https://pbs.twimg.com/media/abc.jpg' }],
          },
        });
      }
      if (target.startsWith('https://oauth.reddit.com/r/')) {
        return Response.json({
          error: 403,
          message: 'Forbidden token super-secret-reddit-token',
        }, { status: 403 });
      }
      return Response.json({ data: [] });
    };

    const xDiscover = await callJson(env, 'discover', { body: { source: 'x', query: 'cats' } });
    assert.equal(xDiscover.status, 200);
    assert.equal(xDiscover.data.added, 1);

    const redditDiscover = await callJson(env, 'discover', { body: { source: 'reddit', query: 'memes' } });
    assert.equal(redditDiscover.status, 400);
    assert.equal(redditDiscover.data.error.includes('super-secret-reddit-token'), false);

    // Invalid FACEBOOK_API_VERSION returns sanitized 500 without leaking config value
    const badConfigEnv = makeEnv({
      FACEBOOK_PAGE_TOKEN: 'tok',
      FACEBOOK_PAGE_ID: '123',
      FACEBOOK_API_VERSION: 'v26.0/../../me',
    });
    const badFb = await callJson(badConfigEnv, 'discover', { body: { source: 'facebook' } });
    assert.equal(badFb.status, 500);
    assert.equal(badFb.data.error.includes('v26.0/../../me'), false);
  });

  it('sanitizes unexpected internal errors to 500 and enforces rate limits', async () => {
    const env = makeEnv();
    env.BUCKET.throwOnList = true;

    const errRes = await callJson(env, 'state');
    assert.equal(errRes.status, 500);
    assert.equal(errRes.data.error, 'Internal server error.');
    assert.equal(JSON.stringify(errRes.data).includes('SECRET_INTERNAL_R2'), false);

    // Test rate limiting via RATE_LIMIT_OVERRIDE with an isolated user ID
    const rateEnv = makeEnv({ RATE_LIMIT_OVERRIDE: '2' });
    const rateHeaders = { 'oai-authenticated-user-id': 'rate-limited-user' };
    assert.equal((await callJson(rateEnv, 'state', { headers: rateHeaders })).status, 200);
    assert.equal((await callJson(rateEnv, 'state', { headers: rateHeaders })).status, 200);
    const limited = await callJson(rateEnv, 'state', { headers: rateHeaders });
    assert.equal(limited.status, 429);
    assert.match(limited.data.error, /Too many requests/);
  });

  it('rejects poisoned cached image bytes in R2 bucket', async () => {
    const env = makeEnv();
    await callJson(env, 'import', {
      body: {
        title: 'Cached PNG',
        url: 'https://www.reddit.com/r/test/1',
        image: 'https://i.redd.it/cached.png',
      },
    });
    const item = (await callJson(env, 'state')).data.items[0];
    await env.BUCKET.put(`images/${item.id}`, new TextEncoder().encode('not-a-png'), {
      httpMetadata: { contentType: 'image/png' },
    });

    const res = await callJson(env, `download/${item.id}`);
    assert.equal(res.status, 400);
    assert.match(res.data.error, /unsupported format/);

    // Valid cached PNG succeeds
    await env.BUCKET.put(`images/${item.id}`, SAMPLE_PNG, {
      httpMetadata: { contentType: 'image/png' },
    });
    const validRes = await worker.fetch(apiRequest(`download/${item.id}`), env);
    assert.equal(validRes.status, 200);
    assert.equal(validRes.headers.get('Content-Type'), 'image/png');
  });
});
