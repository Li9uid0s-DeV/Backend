/**
 * Security, CORS Allowlist, SSRF Protection, IP Hashing & Rate Limiting Utilities
 * Designed for Render Free Tier (512MB RAM) and GlassiumOS Backend.
 */

import { createHash } from 'node:crypto';
import dns from 'node:dns/promises';
import net from 'node:net';
import { Readable } from 'node:stream';

export const MAX_HTML_BYTES = 2 * 1024 * 1024; // 2MB cap for HTML/text rewriting
export const MAX_PROXY_STREAM_BYTES = 50 * 1024 * 1024; // 50MB cap for binary/media relay
export const MAX_REDIRECTS = 5;

export const BROWSER_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36';

export const BLOCKED_UPSTREAM_HEADERS = new Set([
  'x-frame-options',
  'content-security-policy',
  'content-security-policy-report-only',
  'x-content-security-policy',
  'x-webkit-csp',
  'cross-origin-embedder-policy',
  'cross-origin-opener-policy',
  'cross-origin-resource-policy',
  'permissions-policy',
  'set-cookie',
  'set-cookie2',
  'transfer-encoding',
  'connection',
  'keep-alive',
  'content-encoding',
]);

// ============================================================================
// CORS & Origin Allowlist (Step 3)
// ============================================================================
const DEFAULT_ALLOWED_EXACT_ORIGINS = [
  'https://glassiumos.dpdns.org',
  'https://www.glassiumos.dpdns.org',
  'https://li9uid0s-dev.github.io',
  'https://script.google.com',
  'https://script.googleusercontent.com',
];

function parseAllowedOriginsFromEnv() {
  const raw = process.env.ALLOWED_ORIGINS || process.env.CORS_ALLOWED_ORIGINS;
  if (!raw || raw.trim() === '') return null;
  const list = raw
    .split(',')
    .map((s) => s.trim().replace(/\/+$/, '').toLowerCase())
    .filter(Boolean);
  return list.length > 0 ? list : null;
}

export function isOriginAllowed(rawOrigin) {
  if (!rawOrigin || typeof rawOrigin !== 'string') return false;
  const normalized = rawOrigin.trim().replace(/\/+$/, '').toLowerCase();
  if (!normalized || normalized === 'null') return false;

  let parsed;
  try {
    parsed = new URL(normalized);
  } catch {
    return false;
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;

  const envOrigins = parseAllowedOriginsFromEnv();
  if (envOrigins) {
    for (const entry of envOrigins) {
      if (entry === normalized) return true;
      if (entry.startsWith('*.')) {
        const suffix = entry.slice(1); // ".example.com"
        if (parsed.hostname.endsWith(suffix)) return true;
      }
    }
    return false;
  }

  // Default allowlist: GlassiumOS production origins + Apps Script + local development
  if (DEFAULT_ALLOWED_EXACT_ORIGINS.includes(normalized)) return true;
  if (parsed.protocol === 'https:' && parsed.hostname.endsWith('.googleusercontent.com')) {
    // Google Apps Script Web App iframes run on *.googleusercontent.com
    return true;
  }
  if (
    parsed.hostname === 'localhost' ||
    parsed.hostname === '127.0.0.1' ||
    parsed.hostname === '[::1]'
  ) {
    return true;
  }
  return false;
}

export function applyCorsAndFrameHeaders(req, res) {
  const origin = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
  const requestedHeaders = req.headers['access-control-request-headers'];

  res.setHeader('Vary', 'Origin, Access-Control-Request-Headers, Access-Control-Request-Method');

  if (origin && isOriginAllowed(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD');
    res.setHeader(
      'Access-Control-Allow-Headers',
      requestedHeaders || 'Authorization, Content-Type, Range, X-Requested-With, Accept, Origin'
    );
    res.setHeader(
      'Access-Control-Expose-Headers',
      'Content-Range, Accept-Ranges, Content-Length, Content-Type, X-Final-Url, X-Audio-Preview, X-Audio-Bitrate, X-Music-Source, X-Music-Official-Verified, X-Matched-Title, X-Matched-Artist, X-Matched-Duration, X-Music-Reason'
    );
    res.setHeader('Access-Control-Max-Age', '86400');
  } else {
    // Disallowed origin or non-CORS request: do NOT reflect Origin or grant credentials
    res.removeHeader('Access-Control-Allow-Origin');
    res.removeHeader('Access-Control-Allow-Credentials');
  }

  res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
  res.removeHeader('X-Frame-Options');
  res.removeHeader('Content-Security-Policy');
  res.removeHeader('Content-Security-Policy-Report-Only');
}

export function corsMiddleware(req, res, next) {
  const origin = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
  applyCorsAndFrameHeaders(req, res);

  if (req.path && req.path.toLowerCase().endsWith('.wasm')) {
    res.setHeader('Content-Type', 'application/wasm');
  }

  if (req.method === 'OPTIONS') {
    // Return 204 immediately for preflight. Disallowed origins receive NO Access-Control-Allow-Origin header.
    if (!origin) {
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD');
      res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type, Range, X-Requested-With, Accept, Origin');
      res.setHeader('Access-Control-Expose-Headers', 'Content-Range, Accept-Ranges, Content-Length, Content-Type');
    }
    return res.sendStatus(204);
  }

  // Enforce allowlist on cross-origin browser API calls when an explicit Origin header is present
  if (origin && !isOriginAllowed(origin) && req.path.startsWith('/api/')) {
    const serverHost = String(req.headers.host || '').toLowerCase();
    let originHost = '';
    try {
      originHost = new URL(origin).host.toLowerCase();
    } catch {
      originHost = '';
    }
    if (!serverHost || originHost !== serverHost) {
      return res.status(403).json({ ok: false, error: 'Origin not allowed by CORS policy' });
    }
  }

  next();
}

// ============================================================================
// HTML & URL Escaping / Frame Unblocking Helpers
// ============================================================================
export function escapeHtml(value) {
  return String(value || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function stripHtmlFrameBlockers(html) {
  return String(html || '')
    .replace(/<meta[^>]*http-equiv=["']?Content-Security-Policy(?:-Report-Only)?["']?[^>]*>/gi, '')
    .replace(/<meta[^>]*http-equiv=["']?X-Frame-Options["']?[^>]*>/gi, '')
    .replace(/\sintegrity=["'][^"']*["']/gi, '')
    .replace(/\scrossorigin(?:\s*=\s*["'][^"']*["'])?/gi, '');
}

// ============================================================================
// SSRF Protection & Safe Fetch / Streaming (Step 3)
// ============================================================================
export function isPrivateOrBlockedIPv4(ip) {
  const parts = ip.split('.').map((n) => Number.parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a === 169 && b === 254) return true; // Link-local & AWS/GCP/Azure metadata 169.254.169.254
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 192 && b === 0 && (parts[2] === 0 || parts[2] === 2)) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  return false;
}

export function isPrivateOrBlockedIP(ip) {
  const normalized = String(ip || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  const version = net.isIP(normalized);
  if (version === 4) return isPrivateOrBlockedIPv4(normalized);
  if (version === 6) {
    if (normalized === '::' || normalized === '::1') return true;
    if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true;
    if (/^fe[89ab]/.test(normalized) || normalized.startsWith('ff')) return true;
    if (normalized.startsWith('::ffff:')) {
      const mapped = normalized.slice(7);
      return net.isIPv4(mapped) ? isPrivateOrBlockedIPv4(mapped) : true;
    }
    return false;
  }
  return true;
}

export async function validatePublicTargetUrl(rawInput) {
  const trimmed = String(rawInput || '').trim();
  if (!trimmed || trimmed.length > 4096) throw new Error('Invalid target URL');
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  const parsed = new URL(withScheme);

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http and https URLs are allowed');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Credentials in URL are not allowed');
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    !hostname ||
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname === 'metadata.google.internal' ||
    hostname === 'metadata' ||
    hostname === '169.254.169.254'
  ) {
    throw new Error('Local or internal hostnames are blocked');
  }

  if (net.isIP(hostname)) {
    if (isPrivateOrBlockedIP(hostname)) {
      throw new Error('Private or loopback IP addresses are blocked');
    }
    return parsed;
  }

  const records = await dns.lookup(hostname, { all: true, verbatim: true });
  if (!records || records.length === 0) throw new Error('DNS resolution failed');
  for (const record of records) {
    if (isPrivateOrBlockedIP(record.address)) {
      throw new Error('Resolved IP address is private or blocked');
    }
  }
  return parsed;
}

/**
 * Alias matching the GlassiumOS 6 spec name for SSRF validation.
 * Rejects non-http(s) schemes, localhost, loopback, RFC1918 private ranges,
 * link-local/metadata (169.254.169.254), and IPv6 local/ULA addresses.
 */
export async function assertSafeExternalUrl(rawInput) {
  return validatePublicTargetUrl(rawInput);
}

export async function fetchWithSafeRedirects(initialUrl, options = {}, signal) {
  let currentUrl = initialUrl instanceof URL ? initialUrl : await validatePublicTargetUrl(initialUrl);
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const response = await fetch(currentUrl.toString(), {
      ...options,
      redirect: 'manual',
      signal,
    });
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      await response.body?.cancel().catch(() => {});
      if (!location) return { response, finalUrl: currentUrl };
      if (hop === MAX_REDIRECTS) throw new Error('Too many redirects');
      currentUrl = await validatePublicTargetUrl(new URL(location, currentUrl).toString());
      continue;
    }
    return { response, finalUrl: currentUrl };
  }
  throw new Error('Redirect limit exceeded');
}

export async function readBoundedText(body, maxBytes = MAX_HTML_BYTES) {
  if (!body) return '';
  const reader = body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      if (total + value.byteLength > maxBytes) {
        const remaining = maxBytes - total;
        if (remaining > 0) chunks.push(Buffer.from(value.subarray(0, remaining)));
        await reader.cancel().catch(() => {});
        break;
      }
      chunks.push(Buffer.from(value));
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks).toString('utf8');
}

export function streamUpstreamBody(upstream, req, res, controller, maxBytes = MAX_PROXY_STREAM_BYTES) {
  if (!upstream.body) {
    res.end();
    return;
  }
  const nodeStream = Readable.fromWeb(upstream.body);
  let streamedBytes = 0;
  const cleanup = () => {
    if (controller) controller.abort();
    if (!nodeStream.destroyed) nodeStream.destroy();
  };
  req.on('close', cleanup);
  res.on('close', cleanup);
  nodeStream.on('data', (chunk) => {
    streamedBytes += chunk.length;
    if (maxBytes > 0 && streamedBytes > maxBytes) {
      cleanup();
      if (!res.destroyed) res.end();
    }
  });
  nodeStream.on('error', () => {
    if (!res.headersSent) res.status(502).end();
    else if (!res.destroyed) res.destroy();
  });
  nodeStream.pipe(res);
}

// ============================================================================
// Client IP Extraction & Hashing (Step 3 / Step 4)
// ============================================================================
export function extractClientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.trim() !== '') {
    return xff.split(',')[0].trim();
  }
  if (Array.isArray(xff) && xff.length > 0 && xff[0]) {
    return String(xff[0]).split(',')[0].trim();
  }
  const realIp = req.headers['x-real-ip'];
  if (typeof realIp === 'string' && realIp.trim() !== '') {
    return realIp.trim();
  }
  return req.socket?.remoteAddress || '0.0.0.0';
}

/**
 * Exact client IP SHA-256 hash for Glassium Connect LAN rooms (NOT /24 subnet).
 * NOTE (Carrier-NAT risk): Mobile carriers and shared public Wi-Fi often place
 * unrelated users behind the same Carrier-Grade NAT (CGNAT) egress IPv4 address.
 * Devices without a verified Firebase ID token sharing the exact same egress IP
 * will therefore share a `lan_<ipHash>` room. Users needing private cross-network
 * or CGNAT-safe device sync should sign in with a Glassium Account (verified token).
 */
export function hashClientIp(ip) {
  const normalized = String(ip || '0.0.0.0').replace(/^::ffff:/i, '').trim();
  return createHash('sha256').update(normalized).digest('hex');
}

// ============================================================================
// Sliding-Window Rate Limiter & Concurrency Guard (Step 5 & Step 6)
// ============================================================================
export function createRateAndConcurrencyLimiter({
  windowMs = 60_000,
  maxPerIp = 10,
  maxGlobal = 30,
  maxConcurrent = 4,
  dailyMaxGlobal = 0,
}) {
  /** @type {Map<string, number[]>} */
  const ipHits = new Map();
  /** @type {number[]} */
  let globalHits = [];
  /** @type {number[]} */
  let dailyHits = [];
  let activeCount = 0;

  const DAY_MS = 24 * 60 * 60 * 1000;

  // Periodic cleanup to keep memory bounded on Render 512MB
  const pruneTimer = setInterval(() => {
    const cutoff = Date.now() - windowMs;
    for (const [ip, timestamps] of ipHits.entries()) {
      const kept = timestamps.filter((t) => t > cutoff);
      if (kept.length === 0) ipHits.delete(ip);
      else ipHits.set(ip, kept);
    }
    globalHits = globalHits.filter((t) => t > cutoff);
    if (dailyMaxGlobal > 0) {
      const dayCutoff = Date.now() - DAY_MS;
      dailyHits = dailyHits.filter((t) => t > dayCutoff);
    }
  }, Math.max(30_000, windowMs));
  pruneTimer.unref();

  return {
    acquire(clientIp) {
      const now = Date.now();
      const cutoff = now - windowMs;

      if (activeCount >= maxConcurrent) {
        return {
          allowed: false,
          status: 429,
          reason: 'Too many concurrent AI requests',
          retryAfterSec: 3,
        };
      }

      globalHits = globalHits.filter((t) => t > cutoff);
      if (globalHits.length >= maxGlobal) {
        return {
          allowed: false,
          status: 429,
          reason: 'Global AI rate limit exceeded',
          retryAfterSec: Math.ceil(windowMs / 1000),
        };
      }

      if (dailyMaxGlobal > 0) {
        const dayCutoff = now - DAY_MS;
        dailyHits = dailyHits.filter((t) => t > dayCutoff);
        if (dailyHits.length >= dailyMaxGlobal) {
          return {
            allowed: false,
            status: 429,
            reason: 'Daily shared free-tier quota limit reached',
            retryAfterSec: 3600,
          };
        }
      }

      const key = String(clientIp || 'unknown');
      const prev = (ipHits.get(key) || []).filter((t) => t > cutoff);
      if (prev.length >= maxPerIp) {
        ipHits.set(key, prev);
        return {
          allowed: false,
          status: 429,
          reason: 'Per-IP rate limit exceeded',
          retryAfterSec: Math.ceil(windowMs / 1000),
        };
      }

      prev.push(now);
      ipHits.set(key, prev);
      globalHits.push(now);
      if (dailyMaxGlobal > 0) dailyHits.push(now);
      activeCount += 1;

      let released = false;
      return {
        allowed: true,
        release() {
          if (!released) {
            released = true;
            activeCount = Math.max(0, activeCount - 1);
          }
        },
      };
    },
    getStats() {
      const now = Date.now();
      const cutoff = now - windowMs;
      return {
        activeCount,
        maxConcurrent,
        recentGlobalRequests: globalHits.filter((t) => t > cutoff).length,
        maxGlobal,
        maxPerIp,
      };
    },
  };
}
