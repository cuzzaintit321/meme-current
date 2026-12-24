const MAX_BODY_BYTES = 20_000;
const DOWNLOAD_LIMIT_BYTES = 8_000_000;
const UPSTREAM_TIMEOUT_MS = 20_000;
const IMAGE_FETCH_TIMEOUT_MS = 15_000;
const MAX_LIST_PAGES = 100;
const MAX_ITEMS_RETURNED = 2_000;
const LIST_FETCH_CONCURRENCY = 8;
const RATE_LIMIT_WINDOW_MS = 60_000;
const MAX_RATE_LIMIT_KEYS = 1_000;

const PUBLISH_LIMITS = {
  x: 5_000_000,
  facebook: 4_000_000,
  reddit: DOWNLOAD_LIMIT_BYTES,
};

const IMAGE_EXTENSIONS = {
  'image/jpeg': 'jpg',
  'image/png': 'png',
  'image/webp': 'webp',
  'image/gif': 'gif',
};

const ALLOWED_IMAGE_HOSTS = new Set(['i.redd.it', 'preview.redd.it', 'pbs.twimg.com']);
const ALLOWED_SOURCES = new Set(['Manual', 'Reddit', 'X', 'Facebook']);
const ALLOWED_STATUSES = new Set(['inbox', 'approved', 'archived']);
const ITEM_ID_RE = /^[a-f0-9]{64}$/;
const SUBREDDIT_RE = /^[A-Za-z0-9_]{2,50}$/;
const FB_VERSION_RE = /^v\d{1,3}\.\d{1,2}$/;
const REDDIT_BUCKET_RE = /^reddit-uploaded-media\.s3(?:-accelerate(?:\.dualstack)?|\.[a-z0-9-]+)?\.amazonaws\.com$/;
const FB_CDN_HOST_RE = /^(?:[a-z0-9-]+\.)+fbcdn\.net$/;
const RESERVED_HOST_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.localdomain',
  '.arpa',
  '.home',
  '.corp',
  '.lan',
];
const RESERVED_HOSTS = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata',
  'instance-data',
]);
const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const rateLimitStore = new Map();

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
  }
}

function securityHeaders(extra = {}) {
  return {
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    ...extra,
  };
}

function json(data, status = 200, extraHeaders = {}) {
  return Response.json(data, {
    status,
    headers: securityHeaders(extraHeaders),
  });
}

export function cleanText(value, maxLen = 2000) {
  if (value === undefined || value === null) return '';
  if (typeof value !== 'string') {
    throw new HttpError(400, 'Expected a text value.');
  }
  return value.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '').slice(0, maxLen);
}

function isPlainObject(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasDangerousKeys(value, depth = 0) {
  if (depth > 8 || !value || typeof value !== 'object') return false;
  if (Array.isArray(value)) {
    return value.some(item => hasDangerousKeys(item, depth + 1));
  }
  for (const key of Object.keys(value)) {
    if (DANGEROUS_KEYS.has(key)) return true;
    if (hasDangerousKeys(value[key], depth + 1)) return true;
  }
  return false;
}

export function isIpOrReservedHost(rawHost) {
  if (typeof rawHost !== 'string' || !rawHost) return true;
  const host = rawHost.toLowerCase().replace(/\.+$/, '');
  if (!host || host.length > 253) return true;
  if (host.startsWith('[') || host.includes(':')) return true;
  if (RESERVED_HOSTS.has(host)) return true;
  if (RESERVED_HOST_SUFFIXES.some(suffix => host.endsWith(suffix))) return true;
  if (!host.includes('.')) return true;

  const labels = host.split('.');
  const isNumericSegment = segment => /^(?:0x[0-9a-f]+|0[0-7]*|[1-9]\d*)$/i.test(segment);
  if (labels.length >= 1 && labels.length <= 4 && labels.every(isNumericSegment)) {
    return true;
  }

  for (const label of labels) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) return true;
  }

  const tld = labels[labels.length - 1];
  if (/^\d+$/.test(tld)) return true;
  return false;
}

export function isValidPublicHttpsUrl(value) {
  if (typeof value !== 'string' || !value || value.length > 2000) return false;
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== 'https:') return false;
    if (parsed.username || parsed.password) return false;
    if (parsed.port) return false;
    if (isIpOrReservedHost(parsed.hostname)) return false;
    return true;
  } catch {
    return false;
  }
}

export function isAllowedImageHost(hostname) {
  if (typeof hostname !== 'string') return false;
  const normalized = hostname.toLowerCase().replace(/\.+$/, '');
  if (isIpOrReservedHost(normalized)) return false;
  return ALLOWED_IMAGE_HOSTS.has(normalized) || FB_CDN_HOST_RE.test(normalized);
}

export function isValidItemId(id) {
  return typeof id === 'string' && ITEM_ID_RE.test(id);
}

export function verifyImageSignature(bytes, contentType) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0) return false;
  if (contentType === 'image/jpeg') {
    return bytes.byteLength >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
  }
  if (contentType === 'image/png') {
    const pngSig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
    return bytes.byteLength >= pngSig.length && pngSig.every((b, idx) => bytes[idx] === b);
  }
  if (contentType === 'image/gif') {
    if (bytes.byteLength < 6) return false;
    const isGif87a =
      bytes[0] === 0x47 &&
      bytes[1] === 0x49 &&
      bytes[2] === 0x46 &&
      bytes[3] === 0x38 &&
      bytes[4] === 0x37 &&
      bytes[5] === 0x61;
    const isGif89a =
      bytes[0] === 0x47 &&
      bytes[1] === 0x49 &&
      bytes[2] === 0x46 &&
      bytes[3] === 0x38 &&
      bytes[4] === 0x39 &&
      bytes[5] === 0x61;
    return isGif87a || isGif89a;
  }
  if (contentType === 'image/webp') {
    if (bytes.byteLength < 12) return false;
    const isRiff =
      bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46;
    const isWebp =
      bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50;
    return isRiff && isWebp;
  }
  return false;
}

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('');
}

async function sha256Base64(value) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  let binary = '';
  for (const byte of new Uint8Array(digest)) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

function getConfig(env) {
  const rawVersion = typeof env.FACEBOOK_API_VERSION === 'string' && env.FACEBOOK_API_VERSION.trim()
    ? env.FACEBOOK_API_VERSION.trim()
    : 'v26.0';
  if (!FB_VERSION_RE.test(rawVersion)) {
    throw new HttpError(500, 'Invalid server configuration.');
  }
  return {
    reddit: Boolean(env.REDDIT_ACCESS_TOKEN),
    x: Boolean(env.X_ACCESS_TOKEN),
    facebook: Boolean(env.FACEBOOK_PAGE_TOKEN && env.FACEBOOK_PAGE_ID),
    facebookVersion: rawVersion,
  };
}

export function checkRateLimit(bucketKey, maxRequests, windowMs = RATE_LIMIT_WINDOW_MS, now = Date.now()) {
  if (rateLimitStore.size >= MAX_RATE_LIMIT_KEYS) {
    for (const [key, entry] of rateLimitStore.entries()) {
      if (now - entry.windowStart >= windowMs) {
        rateLimitStore.delete(key);
      }
      if (rateLimitStore.size < MAX_RATE_LIMIT_KEYS) break;
    }
    if (rateLimitStore.size >= MAX_RATE_LIMIT_KEYS) {
      const oldestKey = rateLimitStore.keys().next().value;
      if (oldestKey !== undefined) rateLimitStore.delete(oldestKey);
    }
  }

  const current = rateLimitStore.get(bucketKey);
  if (!current || now - current.windowStart >= windowMs) {
    rateLimitStore.set(bucketKey, { count: 1, windowStart: now });
    return { allowed: true, retryAfterSeconds: 0 };
  }

  if (current.count >= maxRequests) {
    const retryAfterSeconds = Math.max(1, Math.ceil((windowMs - (now - current.windowStart)) / 1000));
    return { allowed: false, retryAfterSeconds };
  }

  current.count += 1;
  return { allowed: true, retryAfterSeconds: 0 };
}

export function resetRateLimitsForTest() {
  rateLimitStore.clear();
}

function enforceRateLimit(userId, action, maxRequests, env) {
  const configuredMax = Number(env?.RATE_LIMIT_OVERRIDE);
  const limit = Number.isFinite(configuredMax) && configuredMax > 0 ? configuredMax : maxRequests;
  const result = checkRateLimit(`${userId}:${action}`, limit);
  if (!result.allowed) {
    throw new HttpError(429, `Too many requests. Retry in ${result.retryAfterSeconds}s.`);
  }
}

async function readJsonBody(request) {
  const contentLengthHeader = request.headers.get('content-length');
  if (contentLengthHeader !== null) {
    const declaredLength = Number(contentLengthHeader);
    if (!Number.isFinite(declaredLength) || declaredLength < 0) {
      throw new HttpError(400, 'Invalid Content-Length header.');
    }
    if (declaredLength > MAX_BODY_BYTES) {
      throw new HttpError(413, 'Request too large.');
    }
  }

  if (!request.body) {
    throw new HttpError(400, 'Request body is required.');
  }

  const reader = request.body.getReader();
  const chunks = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      totalBytes += value.byteLength;
      if (totalBytes > MAX_BODY_BYTES) {
        await reader.cancel().catch(() => {});
        throw new HttpError(413, 'Request too large.');
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  if (totalBytes === 0) {
    throw new HttpError(400, 'Request body is required.');
  }

  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  let parsed;
  try {
    parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(merged));
  } catch {
    throw new HttpError(400, 'Invalid JSON payload.');
  }

  if (!isPlainObject(parsed) || hasDangerousKeys(parsed)) {
    throw new HttpError(400, 'Request payload must be a plain JSON object.');
  }

  return parsed;
}

async function readStreamWithLimit(body, maxBytes) {
  if (!body) {
    throw new HttpError(502, 'The source image could not be downloaded.');
  }
  const reader = body.getReader();
  const chunks = [];
  let size = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      size += value.byteLength;
      if (size > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new HttpError(400, 'Image exceeds 8 MB.');
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  if (size === 0) {
    throw new HttpError(400, 'The source image is empty.');
  }

  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return bytes;
}

async function toBytes(body) {
  if (body instanceof Uint8Array) return body;
  return new Uint8Array(await new Response(body).arrayBuffer());
}

async function upstream(url, options = {}) {
  const parsedUrl = new URL(url);
  if (!isValidPublicHttpsUrl(parsedUrl.href)) {
    throw new HttpError(400, 'Invalid upstream endpoint.');
  }

  let response;
  try {
    response = await fetch(parsedUrl.href, {
      ...options,
      redirect: 'error',
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
  } catch (err) {
    if (err?.name === 'TimeoutError' || err?.name === 'AbortError') {
      throw new HttpError(504, 'Platform request timed out.');
    }
    throw new HttpError(502, 'Unable to reach platform endpoint.');
  }

  let data;
  try {
    data = await response.json();
  } catch {
    throw new HttpError(502, 'Platform returned an unreadable response.');
  }

  if (!response.ok || data?.error || data?.json?.errors?.length) {
    throw new HttpError(
      400,
      `Platform rejected the request (${response.status}). Check credentials, permissions, limits, and community requirements.`,
    );
  }
  return data;
}

async function listItems(env) {
  const all = [];
  let cursor;
  let pages = 0;

  do {
    const page = await env.BUCKET.list({ prefix: 'items/', cursor });
    const keys = (page.objects || []).map(obj => obj.key);

    for (let i = 0; i < keys.length; i += LIST_FETCH_CONCURRENCY) {
      const batch = keys.slice(i, i + LIST_FETCH_CONCURRENCY);
      const records = await Promise.all(
        batch.map(async key => {
          const obj = await env.BUCKET.get(key);
          if (!obj) return null;
          try {
            const parsed = await obj.json();
            return isPlainObject(parsed) && isValidItemId(parsed.id) ? parsed : null;
          } catch {
            return null;
          }
        }),
      );
      for (const item of records) {
        if (item) {
          all.push(item);
          if (all.length >= MAX_ITEMS_RETURNED) return all;
        }
      }
    }

    pages += 1;
    cursor = page.truncated && pages < MAX_LIST_PAGES ? page.cursor : undefined;
  } while (cursor);

  return all;
}

function normalizePositiveNumber(value, fallback) {
  if (value === undefined || value === null || value === '') return fallback;
  const num = Number(value);
  return Number.isFinite(num) && num >= 0 ? num : fallback;
}

async function insertItem(env, payload) {
  if (!isPlainObject(payload)) {
    throw new HttpError(400, 'Invalid meme payload.');
  }

  const title = cleanText(payload.title, 2000).trim();
  const url = typeof payload.url === 'string' ? payload.url.trim() : '';
  const image = typeof payload.image === 'string' ? payload.image.trim() : '';

  if (!title || !isValidPublicHttpsUrl(url) || !isValidPublicHttpsUrl(image)) {
    throw new HttpError(400, 'A title, HTTPS source link, and HTTPS image link are required.');
  }

  const source = typeof payload.source === 'string' && ALLOWED_SOURCES.has(payload.source)
    ? payload.source
    : 'Manual';
  const author = payload.author === undefined || payload.author === null
    ? ''
    : cleanText(payload.author, 200).trim();
  const score = Math.floor(normalizePositiveNumber(payload.score, 0));
  const comments = Math.floor(normalizePositiveNumber(payload.comments, 0));
  const rawCreated = Number(payload.created);
  const created = Number.isFinite(rawCreated) && rawCreated > 0 ? rawCreated : Date.now();

  const id = await sha256Hex(image);
  const item = {
    id,
    title,
    caption: title,
    url,
    image,
    source,
    author,
    score,
    comments,
    created,
    status: 'inbox',
    rights: false,
    added: Date.now(),
    deliveries: {},
  };

  const result = await env.BUCKET.put(`items/${id}`, JSON.stringify(item), {
    onlyIf: { etagDoesNotMatch: '*' },
  });
  return Boolean(result);
}

async function discover(env, body) {
  const source = body.source;
  const config = getConfig(env);
  let rows = [];

  if (source === 'reddit') {
    if (!config.reddit) {
      throw new HttpError(400, 'Connect Reddit in server settings first.');
    }
    const rawQuery = body.query === undefined || body.query === null
      ? 'memes'
      : cleanText(body.query, 100).trim() || 'memes';
    const sub = rawQuery.replace(/^r\//i, '');
    if (!SUBREDDIT_RE.test(sub)) {
      throw new HttpError(400, 'Enter one subreddit name.');
    }

    const data = await upstream(
      `https://oauth.reddit.com/r/${encodeURIComponent(sub)}/hot?limit=30&raw_json=1`,
      {
        headers: {
          Authorization: `Bearer ${env.REDDIT_ACCESS_TOKEN}`,
          'User-Agent': env.REDDIT_USER_AGENT || 'web:MemeCurrent:1.0',
        },
      },
    );

    const children = Array.isArray(data?.data?.children) ? data.data.children : [];
    rows = children
      .map(entry => entry?.data)
      .filter(
        post =>
          post &&
          !post.over_18 &&
          !post.stickied &&
          typeof post.url === 'string' &&
          /\.(jpg|jpeg|png|webp)(\?|$)/i.test(post.url) &&
          typeof post.permalink === 'string' &&
          post.permalink.startsWith('/'),
      )
      .map(post => {
        let postUrl;
        try {
          const resolved = new URL(post.permalink, 'https://www.reddit.com');
          postUrl = resolved.hostname === 'www.reddit.com' ? resolved.href : '';
        } catch {
          postUrl = '';
        }
        return {
          title: typeof post.title === 'string' ? post.title : '',
          url: postUrl,
          image: post.url,
          source: 'Reddit',
          author: typeof post.author === 'string' ? post.author : '',
          score: post.score,
          comments: post.num_comments,
          created: Number(post.created_utc) * 1000,
        };
      });
  } else if (source === 'x') {
    if (!config.x) {
      throw new HttpError(400, 'Connect X in server settings first.');
    }
    const rawQuery = body.query === undefined || body.query === null
      ? 'memes'
      : cleanText(body.query, 200).trim() || 'memes';
    const params = new URLSearchParams({
      query: `${rawQuery} has:images -is:retweet`,
      max_results: '30',
      'tweet.fields': 'created_at,public_metrics',
      expansions: 'attachments.media_keys',
      'media.fields': 'url,type',
    });

    const data = await upstream(`https://api.x.com/2/tweets/search/recent?${params}`, {
      headers: { Authorization: `Bearer ${env.X_ACCESS_TOKEN}` },
    });

    const tweets = Array.isArray(data?.data) ? data.data : [];
    const mediaList = Array.isArray(data?.includes?.media) ? data.includes.media : [];
    rows = tweets
      .map(tweet => {
        if (!tweet || typeof tweet.id !== 'string' || !/^[0-9]+$/.test(tweet.id)) return null;
        const keys = Array.isArray(tweet.attachments?.media_keys) ? tweet.attachments.media_keys : [];
        const media = mediaList.find(m => m && keys.includes(m.media_key) && m.type === 'photo');
        if (!media || typeof media.url !== 'string') return null;
        return {
          title: typeof tweet.text === 'string' ? tweet.text : '',
          url: `https://x.com/i/status/${tweet.id}`,
          image: media.url,
          source: 'X',
          score: tweet.public_metrics?.like_count || 0,
          comments: tweet.public_metrics?.reply_count || 0,
          created: Date.parse(tweet.created_at),
        };
      })
      .filter(Boolean);
  } else if (source === 'facebook') {
    if (!config.facebook) {
      throw new HttpError(400, 'Connect your Facebook Page first.');
    }
    const pageId = String(env.FACEBOOK_PAGE_ID).trim();
    if (!/^[A-Za-z0-9_.-]{1,100}$/.test(pageId)) {
      throw new HttpError(500, 'Invalid server configuration.');
    }
    const endpoint =
      `https://graph.facebook.com/${config.facebookVersion}/${encodeURIComponent(pageId)}` +
      '/posts?fields=message,full_picture,permalink_url,created_time,reactions.limit(0).summary(true),comments.limit(0).summary(true)&limit=30';

    const data = await upstream(endpoint, {
      headers: { Authorization: `Bearer ${env.FACEBOOK_PAGE_TOKEN}` },
    });

    const posts = Array.isArray(data?.data) ? data.data : [];
    rows = posts
      .filter(post => post && typeof post.full_picture === 'string' && typeof post.permalink_url === 'string')
      .map(post => ({
        title: typeof post.message === 'string' && post.message.trim() ? post.message : 'Facebook photo',
        url: post.permalink_url,
        image: post.full_picture,
        source: 'Facebook',
        score: post.reactions?.summary?.total_count || 0,
        comments: post.comments?.summary?.total_count || 0,
        created: Date.parse(post.created_time),
      }));
  } else {
    throw new HttpError(400, 'Choose a source.');
  }

  let added = 0;
  let skipped = 0;
  for (const row of rows) {
    if (!row.title?.trim() || !isValidPublicHttpsUrl(row.url) || !isValidPublicHttpsUrl(row.image)) {
      skipped += 1;
      continue;
    }
    if (await insertItem(env, row)) {
      added += 1;
    } else {
      skipped += 1;
    }
  }

  return { added, duplicates: skipped };
}

async function loadImage(env, item) {
  const key = `images/${item.id}`;
  const cached = await env.BUCKET.get(key);
  if (cached) {
    const cachedType = cached.httpMetadata?.contentType;
    if (Object.hasOwn(IMAGE_EXTENSIONS, cachedType)) {
      const cachedBytes = await toBytes(cached.body);
      if (cachedBytes.byteLength > 0 && cachedBytes.byteLength <= DOWNLOAD_LIMIT_BYTES && verifyImageSignature(cachedBytes, cachedType)) {
        return { body: cachedBytes, size: cachedBytes.byteLength, type: cachedType };
      }
    }
    throw new HttpError(400, 'The cached image has an unsupported format.');
  }

  if (!isValidPublicHttpsUrl(item.image)) {
    throw new HttpError(400, 'Invalid image URL.');
  }

  const url = new URL(item.image);
  if (!isAllowedImageHost(url.hostname)) {
    throw new HttpError(400, 'Image downloads and uploads support Reddit, X, and Facebook image hosts.');
  }

  let response;
  try {
    response = await fetch(url.href, {
      redirect: 'error',
      signal: AbortSignal.timeout(IMAGE_FETCH_TIMEOUT_MS),
    });
  } catch (err) {
    if (err?.name === 'TimeoutError' || err?.name === 'AbortError') {
      throw new HttpError(504, 'The source image request timed out.');
    }
    throw new HttpError(502, 'The source image could not be downloaded.');
  }

  const type = response.headers.get('content-type')?.split(';')[0].trim().toLowerCase() || '';
  if (!response.ok || !response.body || !Object.hasOwn(IMAGE_EXTENSIONS, type)) {
    throw new HttpError(400, 'The source image could not be downloaded.');
  }

  const contentLength = response.headers.get('content-length');
  if (contentLength !== null && Number(contentLength) > DOWNLOAD_LIMIT_BYTES) {
    throw new HttpError(400, 'Image exceeds 8 MB.');
  }

  const bytes = await readStreamWithLimit(response.body, DOWNLOAD_LIMIT_BYTES);
  if (!verifyImageSignature(bytes, type)) {
    throw new HttpError(400, 'The downloaded file does not match its declared image format.');
  }

  const ext = IMAGE_EXTENSIONS[type];
  const saved = await env.BUCKET.put(key, bytes, {
    httpMetadata: { contentType: type },
    customMetadata: { ext },
    onlyIf: { etagDoesNotMatch: '*' },
  });

  if (!saved) {
    const winner = await env.BUCKET.get(key);
    if (winner) {
      const winnerType = winner.httpMetadata?.contentType;
      const winnerBytes = await toBytes(winner.body);
      if (Object.hasOwn(IMAGE_EXTENSIONS, winnerType) && verifyImageSignature(winnerBytes, winnerType)) {
        return { body: winnerBytes, size: winnerBytes.byteLength, type: winnerType };
      }
    }
  }

  return { body: bytes, size: bytes.byteLength, type };
}

async function downloadImage(env, id) {
  if (!isValidItemId(id)) {
    throw new HttpError(400, 'Invalid item ID.');
  }
  const itemObj = await env.BUCKET.get(`items/${id}`);
  if (!itemObj) {
    throw new HttpError(400, 'Meme not found.');
  }

  const image = await loadImage(env, await itemObj.json());
  const ext = IMAGE_EXTENSIONS[image.type];
  if (!ext) {
    throw new HttpError(400, 'The cached image has an unsupported format.');
  }

  return new Response(image.body, {
    headers: securityHeaders({
      'Cache-Control': 'private, no-store',
      'Content-Type': image.type,
      'Content-Disposition': `attachment; filename="meme-${id.slice(0, 8)}.${ext}"`,
    }),
  });
}

async function photoForPublish(env, item, channel) {
  const { body, size, type } = await loadImage(env, item);
  if (type !== 'image/jpeg' && type !== 'image/png') {
    throw new HttpError(400, 'Choose a JPG or PNG image to publish.');
  }

  const limit = PUBLISH_LIMITS[channel];
  if (size > limit) {
    throw new HttpError(400, `This destination accepts images up to ${limit / 1_000_000} MB.`);
  }

  const bytes = await toBytes(body);
  if (!verifyImageSignature(bytes, type)) {
    throw new HttpError(400, 'The downloaded file is not a valid JPG or PNG.');
  }

  return {
    blob: new Blob([bytes], { type }),
    filename: `meme-${item.id.slice(0, 8)}.${IMAGE_EXTENSIONS[type]}`,
  };
}

async function uploadRedditImage(headers, photo) {
  const lease = await upstream('https://oauth.reddit.com/api/media/asset.json', {
    method: 'POST',
    headers,
    body: new URLSearchParams({ filepath: photo.filename, mimetype: photo.blob.type }),
  });

  const { action, fields } = lease.args || {};
  if (typeof action !== 'string' || !Array.isArray(fields) || fields.length > 50) {
    throw new HttpError(502, 'Reddit did not provide an image upload.');
  }

  let uploadUrl;
  try {
    uploadUrl = new URL(action, 'https://oauth.reddit.com');
  } catch {
    throw new HttpError(502, 'Reddit returned an unexpected image upload destination.');
  }

  if (!isValidPublicHttpsUrl(uploadUrl.href) || !REDDIT_BUCKET_RE.test(uploadUrl.hostname)) {
    throw new HttpError(502, 'Reddit returned an unexpected image upload destination.');
  }

  const form = new FormData();
  for (const field of fields) {
    if (!field || typeof field.name !== 'string' || typeof field.value !== 'string' || !field.name) {
      throw new HttpError(502, 'Reddit returned malformed upload parameters.');
    }
    form.append(field.name, field.value);
  }

  const key = form.get('key');
  if (
    typeof key !== 'string' ||
    !key ||
    key.startsWith('/') ||
    key.includes('..') ||
    /[\s?#\u0000-\u001f]/.test(key)
  ) {
    throw new HttpError(502, 'Reddit did not provide a valid image key.');
  }

  form.append('file', photo.blob, photo.filename);

  let uploadResponse;
  try {
    uploadResponse = await fetch(uploadUrl.href, {
      method: 'POST',
      body: form,
      redirect: 'error',
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
  } catch {
    throw new HttpError(502, 'Reddit image upload failed.');
  }

  if (!uploadResponse.ok) {
    throw new HttpError(502, `Reddit image upload failed (${uploadResponse.status}).`);
  }

  uploadUrl.pathname = `${uploadUrl.pathname.replace(/\/$/, '')}/${key}`;
  uploadUrl.search = '';
  uploadUrl.hash = '';
  return uploadUrl.href;
}

async function photoPostRequest(env, item, destination, photo) {
  if (destination.channel === 'x') {
    const authorization = `Bearer ${env.X_ACCESS_TOKEN}`;
    const form = new FormData();
    form.append('media_category', 'tweet_image');
    form.append('media', photo.blob, photo.filename);

    const upload = await upstream('https://api.x.com/2/media/upload', {
      method: 'POST',
      headers: { Authorization: authorization },
      body: form,
    });

    const mediaId = upload.data?.id;
    if (!mediaId) {
      throw new HttpError(502, 'X did not return an image attachment ID.');
    }

    return {
      url: 'https://api.x.com/2/tweets',
      headers: {
        Authorization: authorization,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ text: item.caption, media: { media_ids: [mediaId] } }),
    };
  }

  if (destination.channel === 'facebook') {
    const config = getConfig(env);
    const pageId = String(env.FACEBOOK_PAGE_ID).trim();
    if (!/^[A-Za-z0-9_.-]{1,100}$/.test(pageId)) {
      throw new HttpError(500, 'Invalid server configuration.');
    }
    const form = new FormData();
    form.append('source', photo.blob, photo.filename);
    form.append('caption', item.caption);
    form.append('published', 'true');

    return {
      url: `https://graph.facebook.com/${config.facebookVersion}/${encodeURIComponent(pageId)}/photos`,
      headers: { Authorization: `Bearer ${env.FACEBOOK_PAGE_TOKEN}` },
      body: form,
    };
  }

  const headers = {
    Authorization: `Bearer ${env.REDDIT_ACCESS_TOKEN}`,
    'User-Agent': env.REDDIT_USER_AGENT || 'web:MemeCurrent:1.0',
  };
  const uploadedImage = await uploadRedditImage(headers, photo);

  return {
    url: 'https://oauth.reddit.com/api/submit',
    headers,
    body: new URLSearchParams({
      api_type: 'json',
      kind: 'image',
      sr: destination.subreddit,
      title: item.caption.slice(0, 300),
      url: uploadedImage,
      resubmit: 'false',
    }),
  };
}

async function publishItem(env, body) {
  const id = body.id;
  const channel = body.channel;
  const subreddit = typeof body.subreddit === 'string' ? body.subreddit.trim() : '';

  if (!isValidItemId(id)) {
    throw new HttpError(400, 'Invalid item ID.');
  }
  if (typeof channel !== 'string' || !Object.hasOwn(PUBLISH_LIMITS, channel)) {
    throw new HttpError(400, 'Choose a destination.');
  }
  if (!getConfig(env)[channel]) {
    throw new HttpError(400, 'This destination is not connected.');
  }

  const key = `items/${id}`;
  const stored = await env.BUCKET.get(key);
  if (!stored) {
    throw new HttpError(400, 'Item not found.');
  }

  const item = await stored.json();
  if (!item.rights || item.status !== 'approved') {
    throw new HttpError(400, 'Approve this item and confirm permission first.');
  }
  if (Object.values(item.deliveries || {}).some(d => d.status === 'sending')) {
    throw new HttpError(400, 'Another delivery is in progress. Refresh before posting again.');
  }

  const previous = item.deliveries?.[channel];
  if (previous && previous.status !== 'upload failed') {
    throw new HttpError(400, 'This destination has already been attempted. Check its result before posting elsewhere.');
  }

  if (channel === 'reddit' && !SUBREDDIT_RE.test(subreddit)) {
    throw new HttpError(400, 'Enter a destination subreddit.');
  }
  if (channel === 'reddit' && !String(item.caption || '').trim()) {
    throw new HttpError(400, 'Enter a caption before publishing to Reddit.');
  }
  if (channel === 'x' && String(item.caption || '').length > 280) {
    throw new HttpError(400, 'Shorten the X caption to 280 characters or fewer.');
  }

  const photo = await photoForPublish(env, item, channel);
  item.deliveries = item.deliveries || {};
  item.deliveries[channel] = { status: 'sending', at: Date.now() };

  const lock = await env.BUCKET.put(key, JSON.stringify(item), {
    onlyIf: { etagMatches: stored.etag },
  });
  if (!lock) {
    throw new HttpError(400, 'Item changed. Refresh and try again.');
  }

  let submittingPost = false;
  try {
    const { url, headers, body: postBody } = await photoPostRequest(
      env,
      item,
      { channel, subreddit },
      photo,
    );
    submittingPost = true;
    const result = await upstream(url, { method: 'POST', headers, body: postBody });
    const postId =
      result.data?.id ||
      result.post_id ||
      result.id ||
      result.json?.data?.id ||
      result.json?.data?.name;

    if (postId) {
      item.deliveries[channel] = { status: 'published', at: Date.now(), id: postId };
    } else if (channel === 'reddit' && Array.isArray(result.json?.errors)) {
      item.deliveries[channel] = {
        status: 'awaiting confirmation',
        at: Date.now(),
        note: `Reddit can take time to process image posts. Check r/${subreddit} for the post.`,
      };
    } else {
      throw new HttpError(502, 'The platform did not confirm a post ID.');
    }
  } catch (error) {
    const safeMsg = error instanceof HttpError ? error.message : 'Unexpected publishing error.';
    item.deliveries[channel] = {
      status: submittingPost ? 'check required' : 'upload failed',
      at: Date.now(),
      error: `${safeMsg}${submittingPost ? ' Check the destination for this post.' : ' You can retry the image upload.'}`,
    };
  }

  const saved = await env.BUCKET.put(key, JSON.stringify(item), {
    onlyIf: { etagMatches: lock.etag },
  });
  if (!saved) {
    throw new HttpError(500, 'Delivery status could not be saved. Check the destination before trying again.');
  }

  return item;
}

async function updateItem(env, body) {
  if (!isValidItemId(body.id)) {
    throw new HttpError(400, 'Invalid item ID.');
  }

  const key = `items/${body.id}`;
  const stored = await env.BUCKET.get(key);
  if (!stored) {
    throw new HttpError(400, 'Item not found.');
  }

  const item = await stored.json();
  if (Object.values(item.deliveries || {}).some(d => d.status === 'sending')) {
    throw new HttpError(400, 'Posting in progress.');
  }

  if (body.caption !== undefined) {
    item.caption = cleanText(body.caption, 2000);
  }
  if (body.rights !== undefined) {
    if (typeof body.rights !== 'boolean') {
      throw new HttpError(400, 'Invalid rights confirmation.');
    }
    item.rights = body.rights;
  }
  if (body.status !== undefined) {
    if (typeof body.status !== 'string' || !ALLOWED_STATUSES.has(body.status)) {
      throw new HttpError(400, 'Invalid item status.');
    }
    item.status = body.status;
  }
  if (item.status === 'approved' && !item.rights) {
    throw new HttpError(400, 'Confirm permission before approving.');
  }

  const saved = await env.BUCKET.put(key, JSON.stringify(item), {
    onlyIf: { etagMatches: stored.etag },
  });
  if (!saved) {
    throw new HttpError(400, 'Item changed. Refresh.');
  }
  return item;
}

const STYLE_CONTENT = `:root{color-scheme:dark;--bg:#101211;--panel:#191c19;--line:#303630;--muted:#9ba69b;--lime:#ccf76b}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:#eef2e9;font:14px system-ui,sans-serif}
button,input,select,textarea{font:inherit}
button,a,input,select,textarea,summary{outline-offset:4px}
button:focus-visible,a:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible,summary:focus-visible{outline:2px solid var(--lime);outline-offset:3px}
button{cursor:pointer}
button:disabled{opacity:.4;cursor:not-allowed}
button,.button{background:#282e27;color:#e9eee4;border:1px solid #3a4336;border-radius:8px;padding:11px 16px;text-decoration:none;display:inline-block}
button:hover,.button:hover{border-color:var(--lime)}
.primary{background:var(--lime);color:#17210c;border-color:var(--lime);font-weight:700}
.skip-link{position:absolute;left:-9999px;top:8px;background:var(--lime);color:#17210c;font-weight:700;padding:10px 14px;border-radius:8px;z-index:100;text-decoration:none}
.skip-link:focus{left:12px}
aside{position:fixed;inset:0 auto 0 0;width:220px;border-right:1px solid var(--line);padding:30px 20px;display:flex;flex-direction:column}
.brand{font-weight:800;font-size:20px;letter-spacing:-1px}
.brand span{background:var(--lime);color:#17210c;border-radius:8px;display:inline-grid;place-items:center;width:32px;height:32px;margin-right:7px}
.label{font-size:10px;color:var(--muted);letter-spacing:2px;font-weight:700;margin:38px 12px 15px}
nav button{display:flex;justify-content:space-between;align-items:center;border:0;background:none;color:var(--muted);width:100%;text-align:left;margin:5px 0;padding:13px}
nav button.active{background:#293320;color:var(--lime)}
.aside-bottom{margin-top:auto;color:var(--muted);font-size:12px;padding:14px;border-top:1px solid var(--line);line-height:1.8}
.dot{display:inline-block;width:7px;height:7px;background:var(--lime);border-radius:50%;margin-right:7px}
main{margin-left:220px;padding:0 42px 45px;max-width:1700px}
header{height:85px;display:flex;align-items:center;justify-content:space-between;border-bottom:1px solid var(--line);margin-bottom:36px}
.crumb{color:var(--muted);font-size:12px}
.avatar{border:1px solid var(--line);border-radius:50%;padding:10px;font-size:11px}
h1{font-size:36px;letter-spacing:-1.3px;margin:0 0 9px}
h2{font-size:20px;letter-spacing:-.5px}
p{color:var(--muted);line-height:1.6}
section{animation:appear .25s ease}
@keyframes appear{from{opacity:0;transform:translateY(4px)}}
@media(prefers-reduced-motion:reduce){section{animation:none}}
.heading{display:flex;justify-content:space-between;gap:20px;align-items:center;margin-bottom:26px}
.heading p{margin:0}
.hero{background:linear-gradient(115deg,#26331e,#19231b);border:1px solid #3c4c2c;border-radius:14px;padding:29px 32px;display:flex;justify-content:space-between;overflow:hidden;gap:20px;margin-bottom:27px}
.eyebrow{color:var(--lime);font-size:10px;letter-spacing:2px;font-weight:800}
.hero h2{font-size:28px;margin:13px 0 8px}
.hero p{max-width:470px;margin-bottom:22px}
.hero-actions{display:flex;gap:10px;flex-wrap:wrap}
.wave{display:grid;grid-template-columns:repeat(3,1fr);align-items:center;gap:12px;min-width:250px;padding:15px}
.tile{height:108px;width:88px;border-radius:16px;display:grid;place-items:center;font-size:40px;font-weight:700;background:#353c32;border:1px solid #59634e;box-shadow:0 10px 30px #0004;transform:rotate(-12deg)}
.tile:nth-child(2){background:var(--lime);color:#26351a;transform:rotate(5deg);margin-top:-30px}
.tile:nth-child(3){transform:rotate(15deg);color:#e4a475}
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:15px;margin-bottom:30px}
.stat{padding:20px;background:var(--panel);border:1px solid var(--line);border-radius:10px}
.stat span{color:var(--muted);font-size:12px}
.stat strong{display:block;font-size:30px;font-weight:500;margin-top:10px}
.stat-total{font-size:15px;color:var(--muted)}
.toolbar{display:flex;gap:10px;align-items:center;margin:22px 0;flex-wrap:wrap}
.toolbar input{flex:1;min-width:170px}
.toolbar button.chosen{border-color:var(--lime);color:var(--lime)}
input,textarea,select{background:#131713;color:#eef2e9;border:1px solid #3a4238;border-radius:7px;padding:11px}
input:focus,textarea:focus,select:focus{border-color:var(--lime)}
.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:20px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;overflow:hidden}
.card img{width:100%;height:230px;object-fit:contain;background:#080a08}
.card .img-fallback{width:100%;height:230px;display:grid;place-items:center;background:#080a08;color:var(--muted);font-size:12px}
.card .body{padding:18px}
.card h3{margin:13px 0;font-size:16px;line-height:1.45}
.meta{display:flex;justify-content:space-between;font-size:11px;color:var(--muted)}
.badge{font-size:10px;border:1px solid #47553c;border-radius:5px;padding:4px 7px;color:var(--lime)}
.card button{width:100%;margin-top:16px}
.empty{border:1px dashed #404c38;border-radius:12px;padding:48px 24px;text-align:center;background:#171b16}
.empty .icon{font-size:35px;color:var(--lime)}
.empty h2{margin:16px 0 8px}
.empty p{max-width:410px;margin:0 auto 22px}
.footnote{color:var(--muted);font-size:11px;margin-top:18px}
.channels{display:grid;grid-template-columns:repeat(3,1fr);gap:20px}
.channel{padding:25px;border:1px solid var(--line);border-radius:12px;background:var(--panel)}
.channel .symbol{font-size:30px}
.channel h2{margin-bottom:6px}
.channel code{font-size:11px;color:var(--lime);overflow-wrap:anywhere}
.channel p{font-size:12px}
.channel details{line-height:1.9;margin-top:20px}
.channel summary{cursor:pointer;color:var(--lime)}
.notice{padding:18px 20px;background:#20261b;border:1px solid #3c4931;border-radius:10px;color:#c4d2b4;line-height:1.6;margin:20px 0}
dialog{background:#1a1f19;color:#eef2e9;border:1px solid #526146;border-radius:15px;width:min(620px,94vw);padding:28px;max-height:90vh;overflow:auto}
dialog::backdrop{background:#000b;backdrop-filter:blur(5px)}
dialog h2{margin:0 0 20px}
label{display:block;margin:14px 0 7px;color:#bec7b8;font-size:12px}
dialog input:not([type=checkbox]),dialog select,textarea{width:100%}
textarea{min-height:95px;resize:vertical}
.actions{display:flex;justify-content:flex-end;gap:10px;margin-top:22px}
.check{display:flex;gap:10px;align-items:center;line-height:1.5}
.divider{border:0;border-top:1px solid var(--line);margin:25px 0}
.review-img{width:100%;max-height:250px;object-fit:contain;background:#0f120e;border-radius:8px}
.review-links{display:flex;gap:12px;margin:14px 0}
.review-links a{color:var(--lime);font-size:12px}
.destinations{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-top:16px}
.destinations button{padding:10px 5px;font-size:12px}
.result{padding:10px 0;font-size:12px;line-height:1.5;color:#d4dccc}
.error{color:#ffb1a5}
#toast{position:fixed;bottom:25px;left:50%;transform:translateX(-50%);padding:15px 22px;background:var(--lime);color:#17210c;border-radius:8px;z-index:20;box-shadow:0 5px 30px #0006;max-width:90vw;display:none}
#toast.visible{display:block}
a{color:var(--lime)}
@media(max-width:1000px){aside{width:185px}main{margin-left:185px;padding:0 24px 30px}.grid,.channels{grid-template-columns:repeat(2,1fr)}.wave{display:none}.stats{gap:8px}.stat{padding:15px}}
@media(max-width:680px){aside{position:static;width:100%;padding:15px;border-bottom:1px solid var(--line)}aside .label,.aside-bottom{display:none}nav{display:flex;margin-top:15px;gap:4px}nav button{padding:10px 7px;font-size:12px}.brand{font-size:19px}main{margin-left:0;padding:0 18px 30px}header{height:55px;margin-bottom:25px}.heading{align-items:flex-start}h1{font-size:28px}.heading>button{font-size:12px;padding:10px;white-space:nowrap}.hero{padding:24px}.hero h2{font-size:25px}.stats{grid-template-columns:repeat(2,1fr)}.grid,.channels{grid-template-columns:1fr}.destinations{grid-template-columns:1fr}}`;

const SCRIPT_CONTENT = `
let state = { items: [], connections: {} };
let view = 'discover';
let sourceFilter = 'All';
let search = '';
let sort = 'momentum';
let toastTimer = null;

const $ = selector => document.querySelector(selector);
const CHANNEL_NAMES = { x: 'X', facebook: 'Facebook', reddit: 'Reddit' };
const ITEM_ID_RE = /^[a-f0-9]{64}$/;

const safeHref = raw => {
  if (typeof raw !== 'string' || !raw) return '';
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.port) return '';
    const host = parsed.hostname.toLowerCase();
    if (!host.includes('.') || host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) return '';
    return parsed.href;
  } catch {
    return '';
  }
};

const el = (tag, props = {}, ...children) => {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) continue;
    if (key === 'className') {
      node.className = value;
    } else if (key === 'textContent') {
      node.textContent = value;
    } else if (key.startsWith('on') && typeof value === 'function') {
      node.addEventListener(key.slice(2).toLowerCase(), value);
    } else if (typeof value === 'boolean') {
      node.setAttribute(key, '');
    } else {
      node.setAttribute(key, String(value));
    }
  }
  for (const child of children.flat()) {
    if (child === undefined || child === null || child === false) continue;
    node.append(typeof child === 'string' || typeof child === 'number' ? document.createTextNode(String(child)) : child);
  }
  return node;
};

const momentum = p =>
  Math.round(((p.score + p.comments * 2) / Math.pow(Math.max(1, (Date.now() - p.created) / 3600000) + 2, 1.3)) * 10) / 10;

async function api(path, body) {
  const response = await fetch('/api/' + path, body ? {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  } : {});
  let data = {};
  try {
    data = await response.json();
  } catch {
    data = {};
  }
  if (!response.ok) throw Error(data.error || 'Request failed');
  return data;
}

function toast(message) {
  const toastEl = $('#toast');
  toastEl.textContent = message;
  toastEl.classList.add('visible');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastEl.classList.remove('visible'), 5500);
}

async function refresh() {
  try {
    state = await api('state');
    render();
  } catch (err) {
    $('#content').replaceChildren(
      el('div', { className: 'notice error', textContent: err.message }),
      el('button', { type: 'button', textContent: 'Try again', onClick: () => refresh() }),
    );
  }
}

function navigate(nextView) {
  view = nextView;
  document.querySelectorAll('nav button').forEach(btn => {
    const active = btn.dataset.view === nextView;
    btn.classList.toggle('active', active);
    if (active) {
      btn.setAttribute('aria-current', 'page');
    } else {
      btn.removeAttribute('aria-current');
    }
  });
  render();
}

document.querySelectorAll('nav button').forEach(btn => {
  btn.addEventListener('click', () => navigate(btn.dataset.view));
});

function render() {
  const count = status => state.items.filter(p => p.status === status).length;
  const published = state.items.filter(p => Object.values(p.deliveries || {}).some(d => d.status === 'published')).length;

  $('#navCount').textContent = String(count('approved'));
  $('#crumb').textContent = { discover: 'Discover', queue: 'Review queue', history: 'Publishing', channels: 'Channels' }[view];

  if (view === 'channels') {
    renderChannels();
    return;
  }

  const title = {
    discover: 'Catch the next wave.',
    queue: 'Good memes. Ready to go.',
    history: 'Every post, accounted for.',
  }[view];
  const sub = {
    discover: 'Discover what’s moving. Make it your next great post.',
    queue: 'Review captions, confirm permission, and choose where to publish.',
    history: 'Real delivery results from your connected destinations.',
  }[view];

  const section = el('section');
  section.append(
    el('div', { className: 'heading' },
      el('div', {}, el('h1', { textContent: title }), el('p', { textContent: sub })),
      el('button', { type: 'button', className: 'primary', textContent: '＋ Import meme', onClick: importDialog }),
    ),
  );

  if (view === 'discover') {
    const configuredCount = ['x', 'facebook', 'reddit'].filter(c => state.connections[c]).length;
    section.append(
      el('div', { className: 'hero' },
        el('div', {},
          el('span', { className: 'eyebrow', textContent: 'YOUR MEME DISCOVERY ENGINE' }),
          el('h2', { textContent: 'Less scrolling. More signal.' }),
          el('p', { textContent: 'Pull image posts from your sources, surface the fast movers, and give the best ones a second life.' }),
          el('div', { className: 'hero-actions' },
            el('button', { type: 'button', className: 'primary', textContent: '↗ Scan sources', onClick: scanDialog }),
            el('button', { type: 'button', textContent: 'Manage channels', onClick: () => navigate('channels') }),
          ),
        ),
        el('div', { className: 'wave', 'aria-hidden': 'true' },
          el('div', { className: 'tile', textContent: '𝕏' }),
          el('div', { className: 'tile', textContent: 'f' }),
          el('div', { className: 'tile', textContent: 'r/' }),
        ),
      ),
      el('div', { className: 'stats' },
        el('div', { className: 'stat' }, el('span', { textContent: 'Discovered' }), el('strong', { textContent: String(state.items.length) })),
        el('div', { className: 'stat' }, el('span', { textContent: 'Ready to publish' }), el('strong', { textContent: String(count('approved')) })),
        el('div', { className: 'stat' }, el('span', { textContent: 'Published items' }), el('strong', { textContent: String(published) })),
        el('div', { className: 'stat' },
          el('span', { textContent: 'Configured channels' }),
          el('strong', {}, String(configuredCount), el('small', { className: 'stat-total', textContent: ' / 3' })),
        ),
      ),
    );
  }

  const searchInput = el('input', {
    'aria-label': 'Search memes',
    placeholder: 'Search your finds…',
    value: search,
    onInput: e => {
      search = e.target.value;
      renderCards();
    },
  });
  const sortSelect = el('select', {
    'aria-label': 'Sort memes',
    onChange: e => {
      sort = e.target.value;
      renderCards();
    },
  },
    el('option', { value: 'momentum', textContent: 'Momentum score' }),
    el('option', { value: 'score', textContent: 'Most engagement' }),
    el('option', { value: 'recent', textContent: 'Newest first' }),
  );
  sortSelect.value = sort;

  const toolbar = el('div', { className: 'toolbar' },
    el('button', {
      type: 'button',
      className: sourceFilter === 'All' ? 'chosen' : '',
      textContent: 'All sources',
      onClick: () => filterSource('All'),
    }),
    ...['X', 'Facebook', 'Reddit'].map(src =>
      el('button', {
        type: 'button',
        className: sourceFilter === src ? 'chosen' : '',
        textContent: src,
        onClick: () => filterSource(src),
      }),
    ),
    searchInput,
    sortSelect,
  );

  section.append(
    toolbar,
    el('div', { id: 'cards' }),
    el('p', { className: 'footnote' },
      'Momentum = (likes or votes + 2 × comments) ÷ (age in hours + 2)',
      el('sup', { textContent: '1.3' }),
      '. A ranking heuristic, not measured growth. Duplicate image URLs are skipped.',
    ),
  );

  $('#content').replaceChildren(section);
  renderCards();
}

function filterSource(source) {
  sourceFilter = source;
  render();
}

function renderCards() {
  const list = state.items
    .filter(p =>
      (view === 'discover' ? p.status === 'inbox' : view === 'queue' ? p.status === 'approved' : Object.keys(p.deliveries || {}).length > 0) &&
      (sourceFilter === 'All' || p.source === sourceFilter) &&
      String(p.title || '').toLowerCase().includes(search.toLowerCase()),
    )
    .sort((a, b) => (sort === 'score' ? b.score - a.score : sort === 'recent' ? b.created - a.created : momentum(b) - momentum(a)));

  if (!list.length) {
    $('#cards').replaceChildren(
      el('div', { className: 'empty' },
        el('div', { className: 'icon', 'aria-hidden': 'true', textContent: '≈' }),
        el('h2', {
          textContent: view === 'discover'
            ? 'Your next great post starts here.'
            : view === 'queue'
              ? 'Nothing in the queue. Yet.'
              : 'Your publishing story starts next.',
        }),
        el('p', {
          textContent: view === 'discover'
            ? 'Connect a source to discover image posts, or import a meme with its original link.'
            : view === 'queue'
              ? 'Approve a find from Discover and it will appear here, ready for your final review.'
              : 'Posts appear here after a publishing attempt. You’ll see success and errors for each destination.',
        }),
        el('button', {
          type: 'button',
          textContent: view === 'discover' ? 'Scan your first source' : 'Explore discoveries',
          onClick: () => (view === 'discover' ? scanDialog() : navigate('discover')),
        }),
      ),
    );
    return;
  }

  const grid = el('div', { className: 'grid' },
    ...list.map(p => {
      const imgHref = safeHref(p.image);
      const preview = imgHref
        ? el('img', { loading: 'lazy', referrerpolicy: 'no-referrer', src: imgHref, alt: p.title || 'Meme image' })
        : el('div', { className: 'img-fallback', textContent: 'Invalid preview URL' });

      return el('article', { className: 'card' },
        preview,
        el('div', { className: 'body' },
          el('div', { className: 'meta' },
            el('span', { textContent: p.source + ' · ' + new Date(p.created).toLocaleDateString() }),
            el('span', { className: 'badge', textContent: '↗ ' + momentum(p) }),
          ),
          el('h3', { textContent: p.title }),
          el('div', { className: 'meta' },
            el('span', { textContent: '♡ ' + Number(p.score || 0).toLocaleString() + '  ◌ ' + Number(p.comments || 0).toLocaleString() }),
            el('span', { textContent: p.status }),
          ),
          el('button', {
            type: 'button',
            textContent: view === 'history' ? 'View delivery results' : 'Review meme →',
            onClick: () => review(p.id),
          }),
        ),
      );
    }),
  );

  $('#cards').replaceChildren(grid);
}

function openModal(...nodes) {
  const modal = $('#modal');
  modal.replaceChildren(...nodes);
  modal.showModal();
}

function closeModal() {
  $('#modal').close();
}

function formError(err) {
  const elErr = $('#formError');
  if (elErr) elErr.textContent = err.message;
  else toast(err.message);
}

function importDialog() {
  const form = el('form', { id: 'importForm' },
    el('label', { for: 'import-title', textContent: 'Title' }),
    el('input', { id: 'import-title', name: 'title', required: true, maxlength: 500, placeholder: 'What makes this one worth sharing?' }),
    el('label', { for: 'import-url', textContent: 'Original post URL' }),
    el('input', { id: 'import-url', name: 'url', type: 'url', required: true, placeholder: 'https://…' }),
    el('label', { for: 'import-image', textContent: 'Direct image URL' }),
    el('input', { id: 'import-image', name: 'image', type: 'url', required: true, placeholder: 'https://i.redd.it/…' }),
    el('label', { for: 'import-author', textContent: 'Creator / credit' }),
    el('input', { id: 'import-author', name: 'author', maxlength: 200, placeholder: 'Original creator' }),
    el('p', { id: 'formError', className: 'error', role: 'alert' }),
    el('div', { className: 'actions' },
      el('button', { type: 'button', textContent: 'Cancel', onClick: closeModal }),
      el('button', { type: 'submit', className: 'primary', textContent: 'Save to discoveries' }),
    ),
  );

  form.addEventListener('submit', async e => {
    e.preventDefault();
    const btn = e.submitter;
    btn.disabled = true;
    try {
      const result = await api('import', Object.fromEntries(new FormData(form)));
      closeModal();
      toast(result.added ? 'Meme saved.' : 'Already saved — duplicate skipped.');
      await refresh();
    } catch (err) {
      formError(err);
    } finally {
      btn.disabled = false;
    }
  });

  openModal(
    el('h2', { id: 'modal-title', textContent: 'Import a meme' }),
    el('p', { textContent: 'Save an image and its source for review.' }),
    form,
  );
}

function scanDialog() {
  const form = el('form', { id: 'scanForm' },
    el('label', { for: 'scanSource', textContent: 'Source' }),
    el('select', { name: 'source', id: 'scanSource' },
      ...Object.entries(CHANNEL_NAMES).map(([key, name]) =>
        el('option', { value: key, textContent: name + (state.connections[key] ? '' : ' — not configured') }),
      ),
    ),
    el('label', { for: 'scan-query', textContent: 'Search term or subreddit' }),
    el('input', { id: 'scan-query', name: 'query', value: 'memes', placeholder: 'memes', maxlength: 200 }),
    el('p', { textContent: 'Reddit: one subreddit name. X: search terms. Facebook: your configured Page’s recent posts; search is ignored.' }),
    el('p', { id: 'formError', className: 'error', role: 'alert' }),
    el('div', { className: 'actions' },
      el('button', { type: 'button', textContent: 'Cancel', onClick: closeModal }),
      el('button', { type: 'submit', className: 'primary', textContent: 'Scan now' }),
    ),
  );

  form.addEventListener('submit', async e => {
    e.preventDefault();
    const btn = e.submitter;
    btn.disabled = true;
    btn.textContent = 'Scanning…';
    try {
      const result = await api('discover', Object.fromEntries(new FormData(form)));
      closeModal();
      toast(result.added + ' imported · ' + result.duplicates + ' duplicates skipped');
      await refresh();
    } catch (err) {
      formError(err);
    } finally {
      btn.disabled = false;
      btn.textContent = 'Scan now';
    }
  });

  openModal(
    el('h2', { id: 'modal-title', textContent: 'Scan a source' }),
    el('p', { textContent: 'Fetch up to 30 image posts per scan. Already-saved image URLs are skipped.' }),
    form,
  );
}

function review(id) {
  const p = state.items.find(item => item.id === id);
  if (!p) return;

  const imgHref = safeHref(p.image);
  const originalHref = safeHref(p.url);
  const safeId = ITEM_ID_RE.test(p.id) ? p.id : '';

  const previewNode = imgHref
    ? el('img', { className: 'review-img', referrerpolicy: 'no-referrer', src: imgHref, alt: 'Meme preview: ' + (p.title || '') })
    : el('div', { className: 'img-fallback', textContent: 'Invalid preview URL' });

  const downloadLink = safeId
    ? el('a', {
        href: '/api/download/' + safeId,
        id: 'downloadLink',
        textContent: 'Download image file ↓',
        onClick: async e => {
          e.preventDefault();
          try {
            const response = await fetch(downloadLink.href);
            if (!response.ok) {
              const errData = await response.json().catch(() => ({}));
              throw Error(errData.error || 'Download failed');
            }
            const blob = await response.blob();
            const blobUrl = URL.createObjectURL(blob);
            const anchor = document.createElement('a');
            anchor.href = blobUrl;
            const ext = blob.type === 'image/jpeg' ? 'jpg' : (blob.type.split('/')[1] || 'img');
            anchor.download = 'meme-' + safeId.slice(0, 8) + '.' + ext;
            anchor.click();
            setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
            toast('Image downloaded and cached.');
          } catch (err) {
            formError(err);
          }
        },
      })
    : null;

  const linksRow = el('div', { className: 'review-links' },
    originalHref
      ? el('a', { href: originalHref, target: '_blank', rel: 'noopener noreferrer', textContent: 'Open original ↗' })
      : el('span', { className: 'footnote', textContent: 'Original URL unavailable' }),
    downloadLink,
  );

  const captionBox = el('textarea', { id: 'caption', maxlength: 2000 });
  captionBox.value = p.caption || '';
  const rightsBox = el('input', { id: 'rights', type: 'checkbox', checked: Boolean(p.rights) });
  const subredditInput = el('input', { id: 'subreddit', maxlength: 50, placeholder: 'Your community name' });

  const deliveriesNodes = Object.entries(p.deliveries || {}).map(([key, d]) => {
    const parts = [CHANNEL_NAMES[key] + ' · ' + (d.status || '') + (d.id ? ' · ID ' + d.id : '')];
    if (d.note) parts.push(el('br'), d.note);
    if (d.error) parts.push(el('br'), d.error);
    return el('div', { className: 'result' }, ...parts);
  });

  openModal(
    el('h2', { id: 'modal-title', textContent: 'Make it ready.' }),
    previewNode,
    linksRow,
    el('label', { for: 'caption', textContent: 'Caption / Reddit title' }),
    captionBox,
    el('label', { className: 'check', for: 'rights' }, rightsBox, ' I own this content or have permission to repost it.'),
    el('p', { className: 'footnote', textContent: 'Credit: ' + (p.author || 'Not recorded') + '. Publish the actual JPG or PNG file to X, Facebook Pages, or Reddit.' }),
    el('div', { className: 'actions' },
      el('button', { type: 'button', textContent: 'Archive', onClick: () => saveReview(p.id, 'archived') }),
      el('button', { type: 'button', className: 'primary', textContent: 'Save & approve', onClick: () => saveReview(p.id, 'approved') }),
    ),
    el('hr', { className: 'divider' }),
    el('h2', { textContent: 'Publish to a channel' }),
    el('p', { textContent: 'Uses the saved caption. Each button publishes immediately.' }),
    el('label', { for: 'subreddit', textContent: 'Destination subreddit (Reddit only)' }),
    subredditInput,
    el('div', { className: 'destinations' },
      ...Object.entries(CHANNEL_NAMES).map(([key, name]) => {
        const disabled =
          !state.connections[key] ||
          p.status !== 'approved' ||
          !p.rights ||
          Boolean(p.deliveries?.[key] && p.deliveries[key].status !== 'upload failed');
        return el('button', {
          type: 'button',
          disabled,
          textContent: name + ' ↗',
          onClick: e => post(p.id, key, e.currentTarget),
        });
      }),
    ),
    ...deliveriesNodes,
    el('p', { id: 'formError', className: 'error', role: 'alert' }),
    el('div', { className: 'actions' },
      el('button', { type: 'button', textContent: 'Done', onClick: closeModal }),
    ),
  );
}

async function saveReview(id, status) {
  if (status === 'approved' && !$('#rights').checked) {
    formError(Error('Confirm permission before approving.'));
    return;
  }
  try {
    await api('update', {
      id,
      status,
      caption: $('#caption').value,
      rights: $('#rights').checked,
    });
    closeModal();
    await refresh();
    toast(status === 'approved' ? 'Approved. Choose a channel when ready.' : 'Archived.');
    if (status === 'approved') review(id);
  } catch (err) {
    formError(err);
  }
}

async function post(id, channel, btn) {
  btn.disabled = true;
  btn.textContent = 'Publishing…';
  try {
    await api('publish', { id, channel, subreddit: $('#subreddit').value });
    closeModal();
    await refresh();
    review(id);
  } catch (err) {
    formError(err);
    btn.textContent = CHANNEL_NAMES[channel] + ' ↗';
    btn.disabled = false;
  }
}

function renderChannels() {
  const detailsData = {
    x: [
      'Add an OAuth user token with media.write, tweet.write, and read/search access as ',
      el('code', { textContent: 'X_ACCESS_TOKEN' }),
      '. App-only tokens cannot publish.',
    ],
    facebook: [
      'Add ',
      el('code', { textContent: 'FACEBOOK_PAGE_TOKEN' }),
      ' and ',
      el('code', { textContent: 'FACEBOOK_PAGE_ID' }),
      '. The Page token needs permission to read Page engagement and manage posts. Optional: ',
      el('code', { textContent: 'FACEBOOK_API_VERSION' }),
      ' (default v26.0).',
    ],
    reddit: [
      'Add ',
      el('code', { textContent: 'REDDIT_ACCESS_TOKEN' }),
      ' with read and submit scopes. Set ',
      el('code', { textContent: 'REDDIT_USER_AGENT' }),
      ' to your registered application identity. Tokens must be renewed when they expire.',
    ],
  };

  const descriptions = {
    x: 'Discover recent image posts by keyword. Upload a photo and publish it with a caption.',
    facebook: 'Discover posts from your connected Page. Upload and publish photos to that Page.',
    reddit: 'Discover hot image posts by subreddit. Upload a photo and submit an image post to a selected community.',
  };

  const symbols = { x: '𝕏', facebook: 'f', reddit: 'r/' };

  const section = el('section', {},
    el('div', { className: 'heading' },
      el('div', {},
        el('h1', { textContent: 'Three channels. One current.' }),
        el('p', { textContent: 'Connect your accounts to bring discovery and publishing online.' }),
      ),
    ),
    el('div', {
      className: 'notice',
      textContent: 'No accounts are connected automatically. Configuration status means credentials are present; a scan or post verifies access. Tokens stay on the server.',
    }),
    el('div', { className: 'channels' },
      ...Object.entries(CHANNEL_NAMES).map(([key, name]) =>
        el('div', { className: 'channel' },
          el('div', { className: 'symbol', 'aria-hidden': 'true', textContent: symbols[key] }),
          el('h2', { textContent: name }),
          el('span', { className: 'badge', textContent: state.connections[key] ? 'Credentials configured' : 'Setup needed' }),
          el('p', { textContent: descriptions[key] }),
          el('details', {},
            el('summary', { textContent: 'Connection requirements' }),
            el('p', {}, ...detailsData[key]),
          ),
        ),
      ),
    ),
    el('div', {
      className: 'notice',
      textContent: 'Set these values as private server environment variables in this Site’s settings, then redeploy. Start scans and publish images from the dashboard when you’re ready. Renew expired tokens in settings.',
    }),
    el('h2', { textContent: 'How your workflow works' }),
    el('p', { textContent: '1. Configure a source and scan it.   2. Review the highest-ranked finds.   3. Approve and publish to your channels.' }),
    el('p', { className: 'footnote', textContent: 'Facebook discovery is limited to your connected Page. Community rules, API access, and platform rate limits still apply.' }),
  );

  $('#content').replaceChildren(section);
}

refresh();
`;

const HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="description" content="Private workspace for discovering memes, downloading verified image files, and publishing photos to X, Facebook Pages, and Reddit.">
<meta name="robots" content="noindex, nofollow">
<meta name="theme-color" content="#101211">
<title>Meme Current — Catch the next wave</title>
<style>${STYLE_CONTENT}</style>
</head>
<body>
<a class="skip-link" href="#main-content">Skip to main content</a>
<aside>
  <div class="brand"><span aria-hidden="true">≈</span> meme current</div>
  <div class="label">WORKSPACE</div>
  <nav aria-label="Primary navigation">
    <button type="button" data-view="discover" class="active" aria-current="page">◉ &nbsp; Discover <span aria-hidden="true">↗</span></button>
    <button type="button" data-view="queue">▤ &nbsp; Review queue <span id="navCount">0</span></button>
    <button type="button" data-view="history">↗ &nbsp; Publishing</button>
    <button type="button" data-view="channels">⊞ &nbsp; Channels</button>
  </nav>
  <div class="aside-bottom"><span class="dot" aria-hidden="true"></span>Private workspace<br>Find the signal. Ride the wave.</div>
</aside>
<main id="main-content" tabindex="-1">
  <header>
    <div class="crumb">Workspace &nbsp; / &nbsp; <span id="crumb">Discover</span></div>
    <span class="avatar" aria-label="Meme Current workspace">MC</span>
  </header>
  <div id="content"></div>
</main>
<dialog id="modal" aria-labelledby="modal-title"></dialog>
<div id="toast" role="status" aria-live="polite"></div>
<script>${SCRIPT_CONTENT}</script>
</body>
</html>`;

let cachedCspPromise = null;

function getCspHeader() {
  if (!cachedCspPromise) {
    cachedCspPromise = Promise.all([
      sha256Base64(STYLE_CONTENT),
      sha256Base64(SCRIPT_CONTENT),
    ]).then(([styleHash, scriptHash]) =>
      [
        "default-src 'none'",
        `script-src 'sha256-${scriptHash}'`,
        `style-src 'sha256-${styleHash}'`,
        "img-src 'self' https:",
        "connect-src 'self'",
        "form-action 'self'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
        "object-src 'none'",
      ].join('; '),
    );
  }
  return cachedCspPromise;
}

export default {
  async fetch(request, env = {}) {
    let url;
    try {
      url = new URL(request.url);
    } catch {
      return json({ error: 'Invalid request URL.' }, 400);
    }

    try {
      if (url.pathname.startsWith('/api/')) {
        const userId = request.headers.get('oai-authenticated-user-id')?.trim();
        if (!userId) {
          return json({ error: 'Sign in to use Meme Current.' }, 401);
        }

        if (request.method !== 'GET' && request.headers.get('Origin') !== url.origin) {
          return json({ error: 'Invalid origin' }, 403);
        }

        if (!env.BUCKET) {
          return json({ error: 'Persistent storage is unavailable.' }, 503);
        }

        if (url.pathname === '/api/state') {
          if (request.method !== 'GET') {
            return json({ error: 'Method not allowed.' }, 405, { Allow: 'GET' });
          }
          enforceRateLimit(userId, 'read', 120, env);
          return json({ items: await listItems(env), connections: getConfig(env) });
        }

        if (url.pathname === '/api/download' || url.pathname.startsWith('/api/download/')) {
          if (request.method !== 'GET') {
            return json({ error: 'Method not allowed.' }, 405, { Allow: 'GET' });
          }
          enforceRateLimit(userId, 'download', 60, env);
          const idSegment = url.pathname.startsWith('/api/download/')
            ? url.pathname.slice('/api/download/'.length)
            : '';
          if (!idSegment || idSegment.includes('/')) {
            throw new HttpError(400, 'Invalid item ID.');
          }
          return await downloadImage(env, idSegment);
        }

        if (url.pathname === '/api/discover' || url.pathname === '/api/import' || url.pathname === '/api/publish' || url.pathname === '/api/update') {
          if (request.method !== 'POST') {
            return json({ error: 'Method not allowed.' }, 405, { Allow: 'POST' });
          }

          if (url.pathname === '/api/discover') {
            enforceRateLimit(userId, 'discover', 20, env);
            const body = await readJsonBody(request);
            return json(await discover(env, body));
          }
          if (url.pathname === '/api/import') {
            enforceRateLimit(userId, 'write', 60, env);
            const body = await readJsonBody(request);
            return json({ added: await insertItem(env, body) });
          }
          if (url.pathname === '/api/publish') {
            enforceRateLimit(userId, 'publish', 20, env);
            const body = await readJsonBody(request);
            return json(await publishItem(env, body));
          }
          enforceRateLimit(userId, 'write', 60, env);
          const body = await readJsonBody(request);
          return json(await updateItem(env, body));
        }

        return json({ error: 'Not found' }, 404);
      }

      if (request.method !== 'GET' && request.method !== 'HEAD') {
        return json({ error: 'Method not allowed.' }, 405, { Allow: 'GET, HEAD' });
      }

      const csp = await getCspHeader();
      return new Response(request.method === 'HEAD' ? null : HTML, {
        headers: securityHeaders({
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': csp,
          'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
          'Cross-Origin-Opener-Policy': 'same-origin',
          'Cross-Origin-Resource-Policy': 'same-origin',
        }),
      });
    } catch (error) {
      if (error instanceof HttpError) {
        return json({ error: error.message }, error.status);
      }
      return json({ error: 'Internal server error.' }, 500);
    }
  },
};
