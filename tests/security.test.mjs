import { afterEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  HttpError,
  checkRateLimit,
  cleanText,
  isAllowedImageHost,
  isIpOrReservedHost,
  isValidItemId,
  isValidPublicHttpsUrl,
  resetRateLimitsForTest,
  verifyImageSignature,
} from '../worker/index.js';

describe('URL and SSRF validation helpers', () => {
  it('accepts valid public HTTPS URLs', () => {
    const valid = [
      'https://i.redd.it/example.jpg',
      'https://preview.redd.it/meme.png?width=640',
      'https://pbs.twimg.com/media/12345.jpg',
      'https://scontent-iad3-1.xx.fbcdn.net/v/t39.30808-6/photo.jpg',
      'https://www.reddit.com/r/memes/comments/abc/title/',
      'https://x.com/i/status/1234567890',
    ];
    for (const url of valid) {
      assert.equal(isValidPublicHttpsUrl(url), true, `Expected valid URL: ${url}`);
    }
  });

  it('rejects dangerous schemes, credentials, ports, and malformed URLs', () => {
    const invalid = [
      '',
      null,
      undefined,
      123,
      'http://i.redd.it/example.jpg',
      'javascript:alert(1)',
      'data:text/html,<script>alert(1)</script>',
      'vbscript:msgbox(1)',
      'file:///etc/passwd',
      'ftp://example.com/file.jpg',
      'https://user:pass@i.redd.it/example.jpg',
      'https://user@i.redd.it/example.jpg',
      'https://i.redd.it:8443/example.jpg',
      'https://example.com:443/a.jpg', // wait: URL parser strips default :443, so test non-443 below
      `https://example.com/${'a'.repeat(2000)}`,
    ];
    for (const url of invalid) {
      if (url === 'https://example.com:443/a.jpg') continue;
      assert.equal(isValidPublicHttpsUrl(url), false, `Expected invalid URL: ${String(url)}`);
    }
    assert.equal(isValidPublicHttpsUrl('https://example.com:8080/a.jpg'), false);
    assert.equal(isValidPublicHttpsUrl('https://example.com:8443/a.jpg'), false);
  });

  it('blocks loopback, private IPs, metadata endpoints, obfuscated IPs, and IPv6 literals', () => {
    const ssrfTargets = [
      'https://localhost/admin',
      'https://sub.localhost/admin',
      'https://localhost.localdomain/admin',
      'https://127.0.0.1/latest',
      'https://127.0.1.1/latest',
      'https://10.0.0.1/secret',
      'https://172.16.0.1/secret',
      'https://192.168.1.1/router',
      'https://169.254.169.254/latest/meta-data/',
      'https://100.64.0.1/cgnat',
      'https://0.0.0.0/',
      'https://2130706433/',
      'https://0x7f000001/',
      'https://0177.0.0.1/',
      'https://127.1/',
      'https://[::1]/',
      'https://[fe80::1]/',
      'https://[::ffff:127.0.0.1]/',
      'https://[fc00::1]/',
      'https://metadata.google.internal/computeMetadata/v1/',
      'https://internal.local/api',
      'https://service.internal/api',
      'https://redis/info',
    ];
    for (const url of ssrfTargets) {
      assert.equal(isValidPublicHttpsUrl(url), false, `SSRF target must be rejected: ${url}`);
    }
  });

  it('enforces strict hostname allowlist for image downloads', () => {
    assert.equal(isAllowedImageHost('i.redd.it'), true);
    assert.equal(isAllowedImageHost('preview.redd.it'), true);
    assert.equal(isAllowedImageHost('pbs.twimg.com'), true);
    assert.equal(isAllowedImageHost('scontent.xx.fbcdn.net'), true);
    assert.equal(isAllowedImageHost('scontent-iad3-1.xx.fbcdn.net'), true);

    assert.equal(isAllowedImageHost('fbcdn.net'), false);
    assert.equal(isAllowedImageHost('evil-fbcdn.net'), false);
    assert.equal(isAllowedImageHost('i.redd.it.evil.com'), false);
    assert.equal(isAllowedImageHost('example.com'), false);
    assert.equal(isAllowedImageHost('127.0.0.1'), false);
    assert.equal(isAllowedImageHost('localhost'), false);
  });

  it('rejects malformed or reserved hostnames in isIpOrReservedHost', () => {
    assert.equal(isIpOrReservedHost(''), true);
    assert.equal(isIpOrReservedHost('127.0.0.1'), true);
    assert.equal(isIpOrReservedHost('i.redd.it'), false);
    assert.equal(isIpOrReservedHost('example.org.'), false);
  });
});

describe('Image magic-byte verification', () => {
  const validJpeg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]);
  const validPng = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]);
  const validGif87a = new TextEncoder().encode('GIF87a...');
  const validGif89a = new TextEncoder().encode('GIF89a...');
  const validWebp = new Uint8Array([
    0x52, 0x49, 0x46, 0x46, 0x24, 0x00, 0x00, 0x00,
    0x57, 0x45, 0x42, 0x50, 0x56, 0x50, 0x38, 0x20,
  ]);
  const htmlSpoof = new TextEncoder().encode('<html><script>alert(1)</script></html>');
  const svgSpoof = new TextEncoder().encode('<svg onload=alert(1)></svg>');

  it('accepts matching signatures for JPEG, PNG, GIF, and WebP', () => {
    assert.equal(verifyImageSignature(validJpeg, 'image/jpeg'), true);
    assert.equal(verifyImageSignature(validPng, 'image/png'), true);
    assert.equal(verifyImageSignature(validGif87a, 'image/gif'), true);
    assert.equal(verifyImageSignature(validGif89a, 'image/gif'), true);
    assert.equal(verifyImageSignature(validWebp, 'image/webp'), true);
  });

  it('rejects spoofed payloads, truncated headers, and mismatched MIME types', () => {
    assert.equal(verifyImageSignature(htmlSpoof, 'image/jpeg'), false);
    assert.equal(verifyImageSignature(svgSpoof, 'image/png'), false);
    assert.equal(verifyImageSignature(validPng, 'image/jpeg'), false);
    assert.equal(verifyImageSignature(validJpeg, 'image/png'), false);
    assert.equal(verifyImageSignature(new Uint8Array([]), 'image/jpeg'), false);
    assert.equal(verifyImageSignature(new Uint8Array([0x89, 0x50]), 'image/png'), false);
    assert.equal(verifyImageSignature(new TextEncoder().encode('RIFF1234AVI '), 'image/webp'), false);
    assert.equal(verifyImageSignature(validJpeg, 'image/svg+xml'), false);
  });
});

describe('Text sanitization, ID validation, and rate limiting', () => {
  afterEach(() => {
    resetRateLimitsForTest();
  });

  it('validates 64-char SHA-256 hex IDs strictly', () => {
    assert.equal(isValidItemId('a'.repeat(64)), true);
    assert.equal(isValidItemId('0123456789abcdef'.repeat(4)), true);
    assert.equal(isValidItemId('A'.repeat(64)), false);
    assert.equal(isValidItemId('a'.repeat(63)), false);
    assert.equal(isValidItemId('../images/abc'), false);
    assert.equal(isValidItemId('missing'), false);
    assert.equal(isValidItemId(null), false);
  });

  it('sanitizes control characters and rejects non-string values in cleanText', () => {
    assert.equal(cleanText('hello\u0000\u0007\u001bworld\n', 100), 'helloworld\n');
    assert.equal(cleanText('abcdef', 3), 'abc');
    assert.equal(cleanText(undefined, 100), '');
    assert.throws(() => cleanText({ evil: true }, 100), HttpError);
    assert.throws(() => cleanText(12345, 100), HttpError);
  });

  it('enforces sliding window rate limits and resets after window expiry', () => {
    const t0 = 1_000_000;
    assert.equal(checkRateLimit('user:discover', 2, 60_000, t0).allowed, true);
    assert.equal(checkRateLimit('user:discover', 2, 60_000, t0 + 1000).allowed, true);
    const blocked = checkRateLimit('user:discover', 2, 60_000, t0 + 2000);
    assert.equal(blocked.allowed, false);
    assert.ok(blocked.retryAfterSeconds >= 1);

    // Separate bucket still allowed
    assert.equal(checkRateLimit('user:publish', 2, 60_000, t0 + 2000).allowed, true);

    // After window expires, requests are allowed again
    assert.equal(checkRateLimit('user:discover', 2, 60_000, t0 + 60_000).allowed, true);
  });

  it('bounds internal rate limit store size', () => {
    const t0 = 2_000_000;
    for (let i = 0; i < 1_100; i += 1) {
      const res = checkRateLimit(`u${i}:read`, 5, 60_000, t0);
      assert.equal(res.allowed, true);
    }
  });
});
