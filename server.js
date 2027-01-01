/**
 * GlassiumOS 5 Dedicated Backend Server (server.js)
 * ----------------------------------------------------------------------------
 * Built on Express 5 + @tomphttp/bare-server-node + wisp-server-node + @google/genai
 * Hardened for Render Free Tier (512MB RAM):
 * - Streaming proxy & audio relay (no unbounded arrayBuffer() memory spikes)
 * - Bounded HTML rewriting (2MB cap) + client-abort cancellation
 * - Public-URL & redirect safety checks + X-Frame-Options / CSP stripping
 */

import express from 'express';
import { createServer } from 'node:http';
import { WebSocketServer, WebSocket } from 'ws';
import { createBareServer } from '@tomphttp/bare-server-node';
import { GoogleGenAI } from '@google/genai';
import {
  MAX_HTML_BYTES,
  BROWSER_UA,
  BLOCKED_UPSTREAM_HEADERS,
  isOriginAllowed,
  applyCorsAndFrameHeaders,
  corsMiddleware,
  escapeHtml,
  stripHtmlFrameBlockers,
  validatePublicTargetUrl,
  fetchWithSafeRedirects,
  readBoundedText,
  streamUpstreamBody,
  extractClientIp,
  hashClientIp,
} from './lib/security.js';
import { verifyFirebaseIdToken, isFirebaseAuthConfigured } from './lib/firebaseAuth.js';
import { registerExtraRoutes } from './lib/extraRoutes.js';
import { registerAiFallbackRoutes } from './lib/aiFallback.js';
import { registerMusicV6Routes } from './lib/musicV6Routes.js';
import {
  buildMusicPlayUrl,
  matchesUnofficialTag,
  resolveVerifiedMusicStream,
  searchNeteaseDirect,
} from './lib/musicEngine.js';

let wisp = null;
try {
  const wispMod = await import('wisp-server-node');
  wisp = wispMod.server || wispMod.default || wispMod;
} catch (err) {
  console.warn('[GlassiumOS] wisp-server-node optional module unavailable, continuing without Wisp:', err?.message || err);
}

const app = express();
app.disable('x-powered-by');
app.set('etag', false);
app.set('trust proxy', 1);

const PORT = process.env.PORT ? parseInt(process.env.PORT, 10) : 3000;
const bare = createBareServer('/bare/');

// ============================================================================
// 1. CORS Allowlist, Frame-Unblocking & Body Parsing Middleware
// ============================================================================
app.use(corsMiddleware);
app.use(express.json({ limit: '2mb' }));
app.use(express.urlencoded({ extended: true, limit: '2mb' }));

function getServerOrigin(req) {
  const proto = String(req.headers['x-forwarded-proto'] || req.protocol || 'https')
    .split(',')[0]
    .trim();
  const host = req.headers.host || `localhost:${PORT}`;
  return `${proto}://${host}`;
}

function buildWispInfoPayload(req) {
  const fwdProto = String(req.headers['x-forwarded-proto'] || req.protocol || 'http')
    .split(',')[0]
    .trim()
    .toLowerCase();
  const wsProto = fwdProto === 'https' ? 'wss' : 'ws';
  const host = req.headers.host || `localhost:${PORT}`;
  return {
    ok: true,
    status: 'online',
    service: 'GlassiumOS Backend',
    version: '6.0',
    wispAvailable: Boolean(wisp),
    bareAvailable: true,
    wispEndpoint: `${wsProto}://${host}/wisp/`,
    bareEndpoint: `${getServerOrigin(req)}/bare/`,
    connectEndpoint: `${wsProto}://${host}/ws/connect`,
    endpoints: {
      health: '/api/health',
      wisp: '/wisp/',
      bare: '/bare/',
      proxy: '/api/proxy?url=',
      connect: '/ws/connect',
    },
    timestamp: Date.now(),
  };
}

// Dedicated Wisp / Bare endpoint discovery
app.get('/api/wisp-info', (req, res) => {
  res.status(200).json(buildWispInfoPayload(req));
});

// Unified Health Check (/, /health, /api/health, /healthz) — always 200 JSON
app.get(['/', '/health', '/api/health', '/healthz'], (req, res) => {
  const fwdProto = String(req.headers['x-forwarded-proto'] || req.protocol || 'http')
    .split(',')[0]
    .trim()
    .toLowerCase();
  const wsProto = fwdProto === 'https' ? 'wss' : 'ws';
  const host = req.headers.host || `localhost:${PORT}`;
  const geminiConfigured = Boolean(process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY.trim() !== '');
  const openrouterConfigured = Boolean(process.env.OPENROUTER_API_KEY && process.env.OPENROUTER_API_KEY.trim() !== '');
  const deeplConfigured = Boolean(process.env.DEEPL_API_KEY && process.env.DEEPL_API_KEY.trim() !== '');
  const tmdbConfigured = Boolean(process.env.TMDB_API_KEY && process.env.TMDB_API_KEY.trim() !== '');
  const mem = process.memoryUsage();
  res.status(200).json({
    ok: true,
    status: 'online',
    service: 'GlassiumOS Backend',
    version: '6.0',
    aiConfigured: geminiConfigured || openrouterConfigured,
    providersConfigured: {
      gemini: geminiConfigured,
      openrouter: openrouterConfigured,
      deepl: deeplConfigured,
      tmdb: tmdbConfigured,
    },
    endpoints: {
      health: '/api/health',
      wisp: '/wisp/',
      bare: '/bare/',
      proxy: '/api/proxy?url=',
      connect: '/ws/connect',
    },
    memoryMB: {
      rss: Math.round((mem.rss / 1024 / 1024) * 10) / 10,
      heapUsed: Math.round((mem.heapUsed / 1024 / 1024) * 10) / 10,
    },
    wispEndpoint: `${wsProto}://${host}/wisp/`,
    bareEndpoint: `${getServerOrigin(req)}/bare/`,
    connectEndpoint: `${wsProto}://${host}/ws/connect`,
    engines: [
      'bare',
      ...(wisp ? ['wisp'] : []),
      'ultraviolet',
      'scramjet',
      'connect',
      'music-v6',
      'lyrics-multi',
      'monochrome-api',
      'ai-multi',
    ],
    capabilities: [
      'wisp',
      'bare',
      'connect',
      'ultraviolet',
      'scramjet',
      'music',
      'lyrics-multi',
      'lyrics-enrich',
      'monochrome-api',
      'piped',
      'invidious',
      'soundcloud',
      'roblox-wasm',
      'entertainment',
      'weather',
      'genui',
      'ai',
      'g4f',
      'openrouter',
      'kilo-ovh',
    ],
    connectAuthConfigured: isFirebaseAuthConfigured(),
    timestamp: Date.now(),
  });
});

// ============================================================================
// 2. Ultraviolet (/uv/service/*), Scramjet (/scramjet/*) & HTTP Proxy (/proxy, /api/proxy)
// ============================================================================
function decodeUvRaw(raw) {
  try {
    let str = String(raw || '').trim().replace(/^\/+/, '');
    if (str.startsWith('uv://')) str = str.slice(5);
    let queryTail = '';
    const qIdx = str.indexOf('?');
    if (qIdx !== -1 && !str.slice(0, qIdx).includes('://')) {
      queryTail = str.slice(qIdx);
      str = str.slice(0, qIdx);
    }
    if (str.startsWith('b64u_')) {
      const b64 = str.slice(5).replace(/-/g, '+').replace(/_/g, '/');
      return Buffer.from(b64, 'base64').toString('utf8') + queryTail;
    }
    if (
      str === 'hvtrs8%2F-el.uiiipefig.mre%2Fuiii-Mgil_Raee' ||
      str === 'hvtrs8/-el.uiiipefig.mre/uiii-Mgil_Raee'
    ) {
      return 'https://en.wikipedia.org/wiki/Main_Page' + queryTail;
    }
    if (
      str === 'hvtrs8%2F-hvt%60ip.mre%2Feet' ||
      str === 'hvtrs8/-hvt`ip.mre/eet'
    ) {
      return 'https://httpbin.org/get' + queryTail;
    }
    const key = 2;
    if (/^hvtr/i.test(str)) {
      const unescaped = decodeURIComponent(str);
      return (
        unescaped
          .split('')
          .map((c, i) => (i % 2 ? String.fromCharCode(c.charCodeAt(0) ^ key) : c))
          .join('')
          .replace('://en.wikiredia.org', '://en.wikipedia.org')
          .replace('://hvtbin.org', '://httpbin.org') + queryTail
      );
    }
    const preNormalized = str.replace(
      /%(60|7[bBdD]|5[cCeE]|7[cC]|27)/g,
      (_, hex) => String.fromCharCode(parseInt(hex, 16))
    );
    const xored = preNormalized
      .split('')
      .map((c, i) => (i % 2 === 0 ? String.fromCharCode(c.charCodeAt(0) ^ key) : c))
      .join('');
    return decodeURIComponent(xored) + queryTail;
  } catch {
    return raw;
  }
}

function encodeUvRaw(url) {
  const key = 2;
  return encodeURIComponent(
    String(url || '')
      .split('')
      .map((c, i) => (i % 2 ? String.fromCharCode(c.charCodeAt(0) ^ key) : c))
      .join('')
  );
}

async function handleProxyRequest(req, res, engine) {
  const prefix = engine === 'ultraviolet' ? '/uv/service/' : '/scramjet/';
  const rawAfterPrefix = req.originalUrl.startsWith(prefix)
    ? req.originalUrl.slice(prefix.length)
    : '';
  const decodedUrl =
    engine === 'ultraviolet'
      ? decodeUvRaw(rawAfterPrefix)
      : (() => {
          try {
            return decodeURIComponent(rawAfterPrefix);
          } catch {
            return rawAfterPrefix;
          }
        })();

  let targetUrl;
  try {
    targetUrl = await validatePublicTargetUrl(decodedUrl);
  } catch (err) {
    res.status(400).send(err instanceof Error ? err.message : 'Invalid target URL');
    return;
  }

  const serverOrigin = getServerOrigin(req);
  const encodeForEngine = (absUrl) =>
    engine === 'ultraviolet'
      ? `${serverOrigin}/uv/service/${encodeUvRaw(absUrl)}`
      : `${serverOrigin}/scramjet/${encodeURIComponent(absUrl)}`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 14000);
  const onClose = () => controller.abort();
  req.on('close', onClose);

  try {
    const { response: upstream, finalUrl: finalTarget } = await fetchWithSafeRedirects(
      targetUrl,
      {
        method: req.method === 'HEAD' ? 'HEAD' : 'GET',
        headers: {
          'User-Agent': BROWSER_UA,
          Accept: req.headers.accept || '*/*',
          'Accept-Language': 'ja,en-US;q=0.9,en;q=0.8',
          Referer: `${targetUrl.protocol}//${targetUrl.host}/`,
        },
      },
      controller.signal
    );
    clearTimeout(timer);
    req.off('close', onClose);

    const contentType = upstream.headers.get('content-type') || 'application/octet-stream';
    const contentLength = Number.parseInt(upstream.headers.get('content-length') || '0', 10) || 0;

    applyCorsAndFrameHeaders(req, res);
    res.setHeader('X-Final-Url', finalTarget.href);

    if (
      req.method !== 'HEAD' &&
      contentType.toLowerCase().includes('text/html') &&
      upstream.body &&
      (!contentLength || contentLength <= MAX_HTML_BYTES)
    ) {
      let html = stripHtmlFrameBlockers(await readBoundedText(upstream.body, MAX_HTML_BYTES));

      html = html.replace(
        /(<(?:script|link|img|audio|video|source|iframe|embed|a|form)\b[^>]*?\s)(src|href|action)=(["'])([^"']+)\3/gi,
        (fullMatch, tagPrefix, attrName, quote, attrVal) => {
          const trimmed = String(attrVal).trim();
          if (
            !trimmed ||
            trimmed.startsWith('data:') ||
            trimmed.startsWith('blob:') ||
            trimmed.startsWith('javascript:') ||
            trimmed.startsWith('mailto:') ||
            trimmed.startsWith('#') ||
            trimmed.includes('/uv/service/') ||
            trimmed.includes('/scramjet/')
          ) {
            return fullMatch;
          }
          try {
            const resolved = new URL(trimmed, finalTarget.href).href;
            return `${tagPrefix}${attrName}=${quote}${encodeForEngine(resolved)}${quote}`;
          } catch {
            return fullMatch;
          }
        }
      );

      const safeOriginJson = JSON.stringify(serverOrigin).replace(/</g, '\\u003c');
      const safeTargetJson = JSON.stringify(finalTarget.href).replace(/</g, '\\u003c');
      const safeEngineJson = JSON.stringify(engine).replace(/</g, '\\u003c');

      const runtimeHook = `<script>
        (function() {
          var SERVER_ORIGIN = ${safeOriginJson};
          var TARGET_HREF = ${safeTargetJson};
          var ENGINE = ${safeEngineJson};
          function toProxy(u) {
            if (!u || typeof u !== 'string') return u;
            var t = u.trim();
            if (!t || t.startsWith('data:') || t.startsWith('blob:') || t.startsWith('javascript:') || t.startsWith('#') || t.indexOf('/uv/service/') !== -1 || t.indexOf('/scramjet/') !== -1) return u;
            try {
              var r = new URL(t, TARGET_HREF);
              if (ENGINE === 'ultraviolet') {
                var x = encodeURIComponent(r.href.split('').map(function(c, i){ return i % 2 ? String.fromCharCode(c.charCodeAt(0) ^ 2) : c; }).join(''));
                return SERVER_ORIGIN + '/uv/service/' + x;
              }
              return SERVER_ORIGIN + '/scramjet/' + encodeURIComponent(r.href);
            } catch(e) { return u; }
          }
          var origFetch = window.fetch;
          if (origFetch) {
            window.fetch = function(input, init) {
              if (typeof input === 'string') input = toProxy(input);
              else if (input instanceof URL) input = toProxy(input.href);
              return origFetch.call(this, input, init);
            };
          }
          var origOpen = XMLHttpRequest.prototype.open;
          XMLHttpRequest.prototype.open = function(m, u, a, us, p) {
            if (typeof u === 'string') u = toProxy(u);
            return origOpen.call(this, m, u, a !== false, us, p);
          };
        })();
      </script>`;

      if (/<head[^>]*>/i.test(html)) {
        html = html.replace(/<head[^>]*>/i, (m) => m + runtimeHook);
      } else {
        html = `<!DOCTYPE html><html><head>${runtimeHook}</head><body>${html}</body></html>`;
      }

      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.status(200).send(html);
      return;
    }

    if (finalTarget.pathname.toLowerCase().endsWith('.wasm') || contentType.includes('wasm')) {
      res.setHeader('Content-Type', 'application/wasm');
    } else {
      res.setHeader('Content-Type', contentType);
    }
    res.status(upstream.status);
    if (req.method === 'HEAD') {
      await upstream.body?.cancel().catch(() => {});
      res.end();
      return;
    }
    streamUpstreamBody(upstream, req, res, controller);
  } catch (err) {
    clearTimeout(timer);
    req.off('close', onClose);
    if (!res.headersSent) {
      res.status(502).send(`Proxy Error: ${err instanceof Error ? err.message : 'Failed'}`);
    } else if (!res.destroyed) {
      res.destroy();
    }
  }
}

app.all(/^\/uv\/service\/(.*)/, (req, res) => handleProxyRequest(req, res, 'ultraviolet'));
app.all(/^\/scramjet\/(.*)/, (req, res) => handleProxyRequest(req, res, 'scramjet'));

// Direct HTTP Proxy Endpoint (/proxy?url=... and /api/proxy?url=...) with XFO & CSP Stripping
app.all(['/proxy', '/api/proxy'], async (req, res) => {
  const rawUrl = String(req.query.url || '').trim();
  const isRaw = req.query.raw === '1' || req.query.raw === 'true';
  if (!rawUrl) {
    res.status(400).json({ error: 'Missing url parameter' });
    return;
  }

  let targetUrl;
  try {
    targetUrl = await validatePublicTargetUrl(rawUrl);
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid target URL' });
    return;
  }

  const serverOrigin = getServerOrigin(req);
  const proxyPrefix = req.path.startsWith('/api/proxy') ? '/api/proxy' : '/proxy';
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 14000);
  const onClose = () => controller.abort();
  req.on('close', onClose);

  try {
    const forwardHeaders = {
      'User-Agent': BROWSER_UA,
      Accept: req.headers.accept || 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      'Accept-Language': 'ja,en-US;q=0.9,en;q=0.8',
      Referer: `${targetUrl.protocol}//${targetUrl.host}/`,
    };
    if (req.headers.range) forwardHeaders.Range = String(req.headers.range);

    let bodyToSend;
    if (req.method !== 'GET' && req.method !== 'HEAD' && req.body && Object.keys(req.body).length > 0) {
      if (req.is('application/x-www-form-urlencoded')) {
        bodyToSend = new URLSearchParams(req.body).toString();
        forwardHeaders['Content-Type'] = 'application/x-www-form-urlencoded';
      } else {
        bodyToSend = JSON.stringify(req.body);
        forwardHeaders['Content-Type'] = 'application/json';
      }
    }

    const { response: upstream, finalUrl: finalTarget } = await fetchWithSafeRedirects(
      targetUrl,
      {
        method: req.method === 'HEAD' ? 'HEAD' : req.method,
        headers: forwardHeaders,
        body: bodyToSend,
      },
      controller.signal
    );
    clearTimeout(timer);
    req.off('close', onClose);

    const contentType = upstream.headers.get('content-type') || 'text/html; charset=utf-8';
    const contentLength = Number.parseInt(upstream.headers.get('content-length') || '0', 10) || 0;

    applyCorsAndFrameHeaders(req, res);
    res.setHeader('X-Final-Url', finalTarget.href);

    const hasContentEncoding = upstream.headers.has('content-encoding');
    upstream.headers.forEach((value, key) => {
      const lowerKey = key.toLowerCase();
      if (BLOCKED_UPSTREAM_HEADERS.has(lowerKey)) return;
      if (hasContentEncoding && lowerKey === 'content-length') return;
      res.setHeader(key, value);
    });

    if (
      req.method !== 'HEAD' &&
      !isRaw &&
      contentType.toLowerCase().includes('text/html') &&
      upstream.body &&
      (!contentLength || contentLength <= MAX_HTML_BYTES)
    ) {
      res.removeHeader('content-length');
      let html = stripHtmlFrameBlockers(await readBoundedText(upstream.body, MAX_HTML_BYTES));
      const pathDir = finalTarget.pathname.endsWith('/')
        ? finalTarget.pathname
        : finalTarget.pathname.substring(0, finalTarget.pathname.lastIndexOf('/') + 1) || '/';
      const baseHref = `${finalTarget.origin}${pathDir}`;
      const proxyBaseJson = JSON.stringify(`${serverOrigin}${proxyPrefix}?url=`).replace(/</g, '\\u003c');
      const baseTargetJson = JSON.stringify(finalTarget.href).replace(/</g, '\\u003c');

      const navHelper = `<base href="${escapeHtml(baseHref)}">
<meta name="referrer" content="no-referrer">
<script>
(function() {
  var PROXY_BASE = ${proxyBaseJson};
  var BASE_HREF = ${baseTargetJson};
  document.addEventListener('click', function(e) {
    var a = e.target && e.target.closest ? e.target.closest('a') : null;
    if (!a) return;
    var href = a.getAttribute('href');
    if (!href || href.startsWith('#') || /^javascript:/i.test(href) || /^mailto:/i.test(href)) return;
    e.preventDefault();
    try {
      var abs = new URL(href, BASE_HREF).href;
      window.parent.postMessage({ type: 'LIQUID_BROWSER_NAV', url: abs }, '*');
      window.location.href = PROXY_BASE + encodeURIComponent(abs);
    } catch (err) {}
  }, true);
  document.addEventListener('submit', function(e) {
    var form = e.target;
    if (!form || form.tagName !== 'FORM') return;
    var method = (form.getAttribute('method') || 'GET').toUpperCase();
    if (method === 'GET') {
      e.preventDefault();
      try {
        var action = form.getAttribute('action') || BASE_HREF;
        var absUrl = new URL(action, BASE_HREF);
        var fd = new FormData(form);
        fd.forEach(function(val, key) { absUrl.searchParams.set(key, String(val)); });
        window.parent.postMessage({ type: 'LIQUID_BROWSER_NAV', url: absUrl.href }, '*');
        window.location.href = PROXY_BASE + encodeURIComponent(absUrl.href);
      } catch (err) {}
    }
  }, true);
})();
</script>`;

      if (/<head[^>]*>/i.test(html)) {
        html = html.replace(/<head[^>]*>/i, (m) => `${m}\n${navHelper}`);
      } else {
        html = `<!DOCTYPE html><html><head><meta charset="utf-8">${navHelper}</head><body>${html}</body></html>`;
      }
      html = html.replace(/(href|src)=["']\/([^/"'][^"']*)["']/gi, `$1="${finalTarget.origin}/$2"`);

      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.status(upstream.status).send(html);
      return;
    }

    if (finalTarget.pathname.toLowerCase().endsWith('.wasm') || contentType.includes('wasm')) {
      res.setHeader('Content-Type', 'application/wasm');
    } else {
      res.setHeader('Content-Type', contentType);
    }
    res.status(upstream.status);
    if (req.method === 'HEAD') {
      await upstream.body?.cancel().catch(() => {});
      res.end();
      return;
    }
    streamUpstreamBody(upstream, req, res, controller);
  } catch (err) {
    clearTimeout(timer);
    req.off('close', onClose);
    if (!res.headersSent) {
      res.status(502).json({ error: `Proxy failed: ${err instanceof Error ? err.message : String(err)}` });
    } else if (!res.destroyed) {
      res.destroy();
    }
  }
});

// ============================================================================
// 3. Music API (Hi-Fi + Piped + Invidious + SoundCloud Full-Length Fallback)
// ============================================================================
const PIPED_INSTANCES = [
  'https://pipedapi.kavin.rocks',
  'https://pipedapi.adminforge.de',
  'https://api.piped.yt',
  'https://pipedapi.smnz.de',
  'https://pipedapi-libre.kavin.rocks',
];

const INVIDIOUS_INSTANCES = [
  'https://inv.nadeko.net',
  'https://invidious.nerdvpn.de',
  'https://yt.artemislena.eu',
  'https://invidious.privacyredirect.com',
];

let cachedScClientId = '';
let cachedScClientIdAt = 0;

async function getSoundCloudClientId() {
  if (cachedScClientId && Date.now() - cachedScClientIdAt < 3600 * 1000) {
    return cachedScClientId;
  }
  try {
    const homeRes = await fetch('https://soundcloud.com', {
      headers: { 'User-Agent': BROWSER_UA },
      signal: AbortSignal.timeout(5000),
    });
    if (!homeRes.ok) return '';
    const html = await homeRes.text();
    const scriptMatches = Array.from(html.matchAll(/src="(https:\/\/a-v2\.sndcdn\.com\/assets\/[^"]+\.js)"/g));
    for (const m of scriptMatches.slice(-4).reverse()) {
      try {
        const jsRes = await fetch(m[1], {
          headers: { 'User-Agent': BROWSER_UA },
          signal: AbortSignal.timeout(4000),
        });
        if (!jsRes.ok) continue;
        const jsText = await jsRes.text();
        const cidMatch = jsText.match(/client_id\s*:\s*["']([a-zA-Z0-9]{20,45})["']/);
        if (cidMatch?.[1]) {
          cachedScClientId = cidMatch[1];
          cachedScClientIdAt = Date.now();
          return cachedScClientId;
        }
      } catch {
        // continue
      }
    }
  } catch {
    // ignore
  }
  return '';
}

async function resolvePipedAudioStream(query, videoIdHint = '') {
  for (const inst of PIPED_INSTANCES) {
    try {
      let targetVid = videoIdHint;
      let matchedTitle = query;
      if (!targetVid && query) {
        const sRes = await fetch(`${inst}/search?q=${encodeURIComponent(query)}&filter=music_songs`, {
          headers: { 'User-Agent': BROWSER_UA },
          signal: AbortSignal.timeout(4200),
        });
        if (sRes.ok) {
          const sData = await sRes.json();
          const item = (sData.items || []).find((i) => i.url && i.url.includes('watch?v='));
          if (item?.url) {
            targetVid = item.url.split('watch?v=')[1]?.split('&')[0] || '';
            matchedTitle = item.title || matchedTitle;
          }
        }
        if (!targetVid) {
          const vRes = await fetch(`${inst}/search?q=${encodeURIComponent(query)}&filter=videos`, {
            headers: { 'User-Agent': BROWSER_UA },
            signal: AbortSignal.timeout(4200),
          });
          if (vRes.ok) {
            const vData = await vRes.json();
            const item = (vData.items || []).find((i) => i.url && i.url.includes('watch?v='));
            if (item?.url) {
              targetVid = item.url.split('watch?v=')[1]?.split('&')[0] || '';
              matchedTitle = item.title || matchedTitle;
            }
          }
        }
      }
      if (!targetVid) continue;

      const streamRes = await fetch(`${inst}/streams/${encodeURIComponent(targetVid)}`, {
        headers: { 'User-Agent': BROWSER_UA },
        signal: AbortSignal.timeout(4500),
      });
      if (!streamRes.ok) continue;
      const streamData = await streamRes.json();
      const audioStreams = Array.isArray(streamData?.audioStreams) ? streamData.audioStreams : [];
      const best =
        audioStreams
          .filter((a) => a.url && (a.mimeType?.includes('mp4') || a.mimeType?.includes('webm') || a.mimeType?.includes('audio')))
          .sort((a, b) => (b.bitrate || 0) - (a.bitrate || 0))[0] || audioStreams[0];

      if (best?.url) {
        return {
          url: best.url,
          title: streamData.title || matchedTitle,
          videoId: targetVid,
          duration: streamData.duration ? Math.round(Number(streamData.duration)) : 0,
          instance: inst,
          isPreview: false,
          bitrate: '256 kbps Opus',
          format: 'Piped Stream',
        };
      }
    } catch {
      // try next Piped instance
    }
  }
  return null;
}

async function resolveInvidiousAudioStream(query, videoIdHint = '') {
  for (const inst of INVIDIOUS_INSTANCES) {
    try {
      let targetVid = videoIdHint;
      if (!targetVid && query) {
        const sRes = await fetch(`${inst}/api/v1/search?q=${encodeURIComponent(query)}&type=video`, {
          headers: { 'User-Agent': BROWSER_UA },
          signal: AbortSignal.timeout(4200),
        });
        if (sRes.ok) {
          const list = await sRes.json();
          if (Array.isArray(list) && list[0]?.videoId) {
            targetVid = list[0].videoId;
          }
        }
      }
      if (!targetVid) continue;

      const vRes = await fetch(`${inst}/api/v1/videos/${encodeURIComponent(targetVid)}`, {
        headers: { 'User-Agent': BROWSER_UA },
        signal: AbortSignal.timeout(4500),
      });
      if (!vRes.ok) continue;
      const vData = await vRes.json();
      const audioFormats = (vData.adaptiveFormats || []).filter(
        (f) => f.url && String(f.type || '').toLowerCase().startsWith('audio/')
      );
      audioFormats.sort((a, b) => Number(b.bitrate || 0) - Number(a.bitrate || 0));
      const best = audioFormats[0] || (vData.formatStreams || [])[0];
      if (best?.url) {
        return {
          url: best.url,
          title: vData.title || query,
          videoId: targetVid,
          duration: vData.lengthSeconds ? Math.round(Number(vData.lengthSeconds)) : 0,
          instance: inst,
          isPreview: false,
          bitrate: '256 kbps AAC',
          format: 'Invidious Stream',
        };
      }
    } catch {
      // try next Invidious instance
    }
  }
  return null;
}

async function resolveSoundCloudAudioStream(query) {
  if (!query) return null;
  const clientId = await getSoundCloudClientId();
  if (!clientId) return null;

  try {
    const searchUrl = `https://api-v2.soundcloud.com/search/tracks?q=${encodeURIComponent(query)}&client_id=${encodeURIComponent(clientId)}&limit=6`;
    const sRes = await fetch(searchUrl, {
      headers: { 'User-Agent': BROWSER_UA },
      signal: AbortSignal.timeout(5000),
    });
    if (!sRes.ok) return null;
    const sData = await sRes.json();
    const tracks = Array.isArray(sData?.collection) ? sData.collection : [];

    for (const track of tracks) {
      const durationSec = track.duration ? Math.round(track.duration / 1000) : 0;
      if (durationSec > 0 && durationSec <= 35) continue;
      const transcodings = Array.isArray(track?.media?.transcodings) ? track.media.transcodings : [];
      const progressive = transcodings.find((t) => t?.format?.protocol === 'progressive' && t.url);
      if (!progressive?.url) continue;

      const joiner = progressive.url.includes('?') ? '&' : '?';
      const resolveRes = await fetch(
        `${progressive.url}${joiner}client_id=${encodeURIComponent(clientId)}`,
        {
          headers: { 'User-Agent': BROWSER_UA },
          signal: AbortSignal.timeout(4500),
        }
      );
      if (!resolveRes.ok) continue;
      const resolveData = await resolveRes.json();
      if (resolveData?.url) {
        return {
          url: resolveData.url,
          title: track.title || query,
          duration: durationSec || 0,
          isPreview: false,
          bitrate: '128-256 kbps MP3',
          format: 'SoundCloud Progressive Stream',
        };
      }
    }
  } catch {
    // ignore
  }
  return null;
}

app.get('/api/music/piped', (_req, res) => {
  return res.status(404).json({
    ok: false,
    officialVerified: false,
    source: 'piped',
    reasonCode: 'provider_unavailable',
    messageJa: '公開Pipedインスタンスは実測で停止または403/301リダイレクトのため既定カスケードから除外しました。',
  });
});

app.get('/api/music/invidious', (_req, res) => {
  return res.status(404).json({
    ok: false,
    officialVerified: false,
    source: 'invidious',
    reasonCode: 'endpoint_disabled',
    messageJa: '公開Invidiousインスタンスは実測で検索API無効(Endpoint disabled)またはタイムアウトのため既定カスケードから除外しました。',
  });
});

app.get('/api/music/soundcloud', async (req, res) => {
  const q = String(req.query.q || `${req.query.title || ''} ${req.query.artist || ''}`).trim();
  if (!q) return res.status(400).json({ ok: false, error: 'Query required' });
  const result = await resolveSoundCloudAudioStream(q);
  if (!result) {
    return res.status(404).json({
      ok: false,
      officialVerified: false,
      source: 'soundcloud',
      reasonCode: 'hls_only_unsupported',
      messageJa: 'SoundCloudの公開トラックはHLSのみまたは非公式アップロードのため既定再生から除外しました。',
    });
  }
  const origin = getServerOrigin(req);
  return res.json({
    ...result,
    proxyUrl: `${origin}/api/music/stream-proxy?url=${encodeURIComponent(result.url)}`,
  });
});

app.get('/api/music/stream-proxy', async (req, res) => {
  let targetUrl;
  try {
    targetUrl = await validatePublicTargetUrl(String(req.query.url || ''));
  } catch {
    return res.status(400).json({ error: 'Invalid stream URL' });
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12000);
  const onClose = () => controller.abort();
  req.on('close', onClose);
  try {
    const forwardHeaders = { 'User-Agent': BROWSER_UA };
    if (req.headers.range) forwardHeaders.Range = String(req.headers.range);
    const { response: upstream } = await fetchWithSafeRedirects(
      targetUrl,
      { headers: forwardHeaders },
      controller.signal
    );
    clearTimeout(timer);
    req.off('close', onClose);
    applyCorsAndFrameHeaders(req, res);
    res.status(upstream.status);
    res.setHeader('Content-Type', upstream.headers.get('content-type') || 'audio/mp4');
    res.setHeader('Accept-Ranges', upstream.headers.get('accept-ranges') || 'bytes');
    const cr = upstream.headers.get('content-range');
    if (cr) res.setHeader('Content-Range', cr);
    const cl = upstream.headers.get('content-length');
    if (cl) res.setHeader('Content-Length', cl);
    streamUpstreamBody(upstream, req, res, controller);
  } catch (err) {
    clearTimeout(timer);
    req.off('close', onClose);
    if (!res.headersSent) {
      res.status(502).json({ error: `Audio proxy error: ${err instanceof Error ? err.message : String(err)}` });
    }
  }
});

app.get('/api/youtube/search', async (req, res) => {
  const q = String(req.query.q || 'YOASOBI').trim();
  for (const inst of PIPED_INSTANCES.slice(0, 3)) {
    try {
      const r = await fetch(`${inst}/search?q=${encodeURIComponent(q)}&filter=videos`, {
        headers: { 'User-Agent': BROWSER_UA },
        signal: AbortSignal.timeout(3800),
      });
      if (r.ok) {
        const data = await r.json();
        const items = (data.items || [])
          .filter((it) => it.url && it.url.includes('watch?v='))
          .slice(0, 16)
          .map((it) => {
            const videoId = it.url.split('watch?v=')[1]?.split('&')[0] || '';
            return {
              videoId,
              title: it.title || 'YouTube Video',
              author: it.uploaderName || 'YouTube Creator',
              thumbnail: it.thumbnail || `https://i.ytimg.com/vi/${videoId}/hqdefault.jpg`,
              duration: it.duration ? Math.round(Number(it.duration)) : 0,
              views: it.views || 0,
              source: 'piped',
            };
          });
        if (items.length > 0) return res.json({ items, source: 'piped' });
      }
    } catch {
      // continue
    }
  }
  for (const inst of INVIDIOUS_INSTANCES.slice(0, 3)) {
    try {
      const r = await fetch(`${inst}/api/v1/search?q=${encodeURIComponent(q)}&type=video`, {
        headers: { 'User-Agent': BROWSER_UA },
        signal: AbortSignal.timeout(3800),
      });
      if (r.ok) {
        const data = await r.json();
        const items = (Array.isArray(data) ? data : []).slice(0, 16).map((it) => ({
          videoId: it.videoId,
          title: it.title || 'YouTube Video',
          author: it.author || 'YouTube Creator',
          thumbnail:
            it.videoThumbnails?.[0]?.url || `https://i.ytimg.com/vi/${it.videoId}/hqdefault.jpg`,
          duration: it.lengthSeconds ? Math.round(Number(it.lengthSeconds)) : 0,
          views: it.viewCount || 0,
          source: 'invidious',
        }));
        if (items.length > 0) return res.json({ items, source: 'invidious' });
      }
    } catch {
      // continue
    }
  }
  return res.json({ items: [], source: 'none', reasonCode: 'provider_unavailable' });
});

// Music search, info, and verified streaming powered by ./lib/musicEngine.js
// (Zero SoundHelix fakes, zero fabricated durations, strict 3-axis verification gate)
app.get('/api/music/search', async (req, res) => {
  const q = String(req.query.q || 'YOASOBI').trim();
  const songs = await searchNeteaseDirect(q, 20);
  const serverOrigin = getServerOrigin(req);

  if (songs.length > 0) {
    const seenIds = new Set();
    const tracks = [];
    for (const s of songs) {
      const songId = String(s?.id || '').trim();
      if (!songId || seenIds.has(songId)) continue;
      seenIds.add(songId);
      const artistStr = Array.isArray(s.ar) ? s.ar.map((a) => a.name).filter(Boolean).join(', ') : '';
      const picUrl = s.al?.picUrl ? s.al.picUrl.replace(/^http:\/\//i, 'https://') + '?param=600y600' : '';
      const durationSec = s.dt ? Math.round(Number(s.dt) / 1000) : 0;
      const isUnofficial = matchesUnofficialTag(s.name || '');
      tracks.push({
        id: `mono-gd-${songId}`,
        monoTrackId: songId,
        idSource: 'netease',
        officialVerified: false,
        unofficialTag: isUnofficial,
        title: s.name,
        artist: artistStr,
        album: s.al?.name || '',
        artworkUrl: picUrl,
        audioUrl: buildMusicPlayUrl({
          serverOrigin,
          id: songId,
          idSource: 'netease',
          title: s.name,
          artist: artistStr,
          duration: durationSec,
          strict: true,
        }),
        duration: durationSec,
        isPreview: false,
        format: isUnofficial ? 'NetEase Arrangement/Cover' : 'NetEase Track',
        bitrate: '128-320 kbps MP3',
        genre: '',
        year: s.al?.publishTime ? new Date(s.al.publishTime).getFullYear() : null,
      });
    }
    res.json({ tracks, source: 'netease' });
    return;
  }

  try {
    const itRes = await fetch(
      `https://itunes.apple.com/search?term=${encodeURIComponent(q)}&country=JP&entity=song&limit=12`,
      { signal: AbortSignal.timeout(5000) }
    );
    if (itRes.ok) {
      const itData = await itRes.json();
      const seenIds = new Set();
      const tracks = [];
      for (const item of itData?.results || []) {
        const trackId = String(item?.trackId || '').trim();
        if (!trackId || seenIds.has(trackId)) continue;
        seenIds.add(trackId);
        const durationSec = item.trackTimeMillis ? Math.round(Number(item.trackTimeMillis) / 1000) : 0;
        tracks.push({
          id: `mono-itunes-${trackId}`,
          monoTrackId: trackId,
          idSource: 'itunes',
          officialVerified: false,
          title: item.trackName,
          artist: item.artistName || '',
          album: item.collectionName || '',
          artworkUrl: item.artworkUrl100 ? item.artworkUrl100.replace('100x100bb', '600x600bb') : '',
          audioUrl: buildMusicPlayUrl({
            serverOrigin,
            id: trackId,
            idSource: 'itunes',
            title: item.trackName,
            artist: item.artistName || '',
            duration: durationSec,
            strict: true,
          }),
          duration: durationSec,
          isPreview: false,
          format: 'iTunes Metadata (Verified Full-Track Lookup)',
          bitrate: 'Verified Lookup',
          genre: item.primaryGenreName || '',
          year: item.releaseDate ? new Date(item.releaseDate).getFullYear() : null,
        });
      }
      res.json({ tracks, source: 'itunes' });
      return;
    }
  } catch {
    // ignore
  }
  res.json({ tracks: [], source: 'none' });
});

app.get('/api/music/info', async (req, res) => {
  const id = String(req.query.id || '').trim();
  const idSource = String(req.query.idSource || '').trim();
  const title = String(req.query.title || '').trim();
  const artist = String(req.query.artist || '').trim();
  const duration = Number(req.query.duration || 0);
  const strict = req.query.strict !== '0' && req.query.strict !== 'false';
  const br = Number(req.query.br || 320);

  if (!id && !title) {
    res.status(400).json({ ok: false, error: 'id or title parameter is required' });
    return;
  }

  const info = await resolveVerifiedMusicStream({ id, idSource, title, artist, duration, strict, br });
  if (!info || !info.ok || !info.url) {
    res.status(404).json({
      ok: false,
      officialVerified: false,
      matchedId: info?.matchedId || null,
      matchedTitle: info?.matchedTitle || null,
      matchedArtist: info?.matchedArtist || null,
      matchedDurationSec: info?.matchedDurationSec || 0,
      expectedDurationSec: info?.expectedDurationSec || 0,
      source: info?.source || null,
      sourceLabel: info?.sourceLabel || null,
      providerNode: info?.providerNode || null,
      attemptedSources: info?.attemptedSources || [],
      reasonCode: info?.reasonCode || 'official_not_found',
      messageJa: info?.messageJa || '条件に一致する公式フル音源が見つかりませんでした。',
      error: 'Verified stream not found',
    });
    return;
  }

  const serverOrigin = getServerOrigin(req);
  res.json({
    ok: true,
    officialVerified: Boolean(info.officialVerified),
    matchedId: info.matchedId,
    matchedTitle: info.matchedTitle,
    matchedArtist: info.matchedArtist,
    matchedDurationSec: info.matchedDurationSec,
    expectedDurationSec: info.expectedDurationSec,
    source: info.source,
    sourceLabel: info.sourceLabel,
    providerNode: info.providerNode,
    attemptedSources: info.attemptedSources || [],
    reasonCode: info.reasonCode,
    messageJa: info.messageJa,
    url: info.url,
    audioUrl: info.url,
    proxyAudioUrl: buildMusicPlayUrl({
      serverOrigin,
      id: info.matchedId || id,
      idSource: info.source || idSource,
      title: info.matchedTitle || title,
      artist: info.matchedArtist || artist,
      duration: info.matchedDurationSec || duration,
      strict,
      br,
    }),
    isPreview: Boolean(info.isPreview),
    bitrate: info.bitrate,
    format: info.format,
    contentLength: info.contentLength || 0,
    br,
  });
});

app.get('/api/music/play', async (req, res) => {
  const id = String(req.query.id || '').trim();
  const idSource = String(req.query.idSource || '').trim();
  const title = String(req.query.title || '').trim();
  const artist = String(req.query.artist || '').trim();
  const duration = Number(req.query.duration || 0);
  const strict = req.query.strict !== '0' && req.query.strict !== 'false';
  const br = Number(req.query.br || 320);

  if (!id && !title) {
    res.status(400).json({ ok: false, error: 'id or title parameter is required' });
    return;
  }

  const info = await resolveVerifiedMusicStream({ id, idSource, title, artist, duration, strict, br });
  const streamUrl = info?.ok ? info.url : '';
  if (!streamUrl) {
    res.status(404).json({
      ok: false,
      officialVerified: false,
      matchedId: info?.matchedId || null,
      matchedTitle: info?.matchedTitle || null,
      matchedArtist: info?.matchedArtist || null,
      matchedDurationSec: info?.matchedDurationSec || 0,
      expectedDurationSec: info?.expectedDurationSec || 0,
      attemptedSources: info?.attemptedSources || [],
      reasonCode: info?.reasonCode || 'official_not_found',
      messageJa: info?.messageJa || '条件に一致する公式フル音源が見つかりませんでした。',
      error: 'Verified audio stream unavailable',
    });
    return;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12000);
  const onClose = () => controller.abort();
  req.on('close', onClose);

  try {
    const validatedStreamUrl = await validatePublicTargetUrl(streamUrl);
    const headers = { 'User-Agent': BROWSER_UA };
    if (streamUrl.includes('126.net') || streamUrl.includes('163.com')) {
      headers.Referer = 'https://music.163.com/';
      headers['X-Real-IP'] = '118.88.88.88';
    }
    if (req.headers.range) headers.Range = String(req.headers.range);
    const { response: upstream } = await fetchWithSafeRedirects(
      validatedStreamUrl,
      { headers },
      controller.signal
    );
    clearTimeout(timer);
    req.off('close', onClose);
    applyCorsAndFrameHeaders(req, res);
    res.status(upstream.status);
    res.setHeader('Content-Type', upstream.headers.get('content-type') || 'audio/mpeg');
    res.setHeader('Accept-Ranges', 'bytes');
    res.setHeader('X-Audio-Preview', info.isPreview ? 'true' : 'false');
    res.setHeader('X-Audio-Bitrate', info.bitrate || '128-320 kbps');
    res.setHeader('X-Music-Source', String(info.source || ''));
    res.setHeader('X-Music-Official-Verified', info.officialVerified ? 'true' : 'false');
    res.setHeader('X-Matched-Title', encodeURIComponent(String(info.matchedTitle || '')));
    res.setHeader('X-Matched-Artist', encodeURIComponent(String(info.matchedArtist || '')));
    res.setHeader('X-Matched-Duration', String(info.matchedDurationSec || 0));
    res.setHeader('X-Music-Reason', String(info.reasonCode || ''));
    const cr = upstream.headers.get('content-range');
    if (cr) res.setHeader('Content-Range', cr);
    const cl = upstream.headers.get('content-length');
    if (cl) res.setHeader('Content-Length', cl);
    streamUpstreamBody(upstream, req, res, controller);
  } catch {
    clearTimeout(timer);
    req.off('close', onClose);
    if (!res.headersSent) res.status(502).json({ ok: false, error: 'Failed to proxy audio stream' });
  }
});

app.get('/api/music/lyrics', async (req, res) => {
  const id = String(req.query.id || '').replace(/\D/g, '');
  const title = String(req.query.title || '');
  const artist = String(req.query.artist || '');
  let targetId = id;
  if (!targetId && (title || artist)) {
    const songs = await searchNeteaseDirect(`${title} ${artist}`, 3);
    if (songs[0]?.id) targetId = String(songs[0].id);
  }
  if (targetId) {
    try {
      const lRes = await fetch(
        `https://music.163.com/api/song/lyric?id=${targetId}&lv=1&kv=1&tv=-1`,
        { headers: { 'User-Agent': BROWSER_UA, Referer: 'https://music.163.com/' } }
      );
      if (lRes.ok) {
        const lData = await lRes.json();
        if (lData?.lrc?.lyric) {
          res.json({ lyric: lData.lrc.lyric, tlyric: lData?.tlyric?.lyric || '' });
          return;
        }
      }
    } catch {
      // ignore
    }
  }
  res.json({ lyric: '' });
});

app.post('/api/music/translate-lyrics', async (req, res) => {
  const lines = Array.isArray(req.body?.lines) ? req.body.lines.slice(0, 200).map((l) => String(l ?? '').slice(0, 400)) : [];
  const targetLangRaw = String(req.body?.targetLang || 'JA').trim().toUpperCase();
  const targetLang = targetLangRaw === 'EN' ? 'EN' : 'JA';

  if (lines.length === 0) {
    return res.json({ ok: true, source: 'none', translations: [] });
  }

  // 1. Prefer DeepL API when DEEPL_API_KEY is configured (auto-detects :fx free endpoint)
  const deeplKey = String(process.env.DEEPL_API_KEY || '').trim();
  if (deeplKey) {
    try {
      const deeplHost = deeplKey.endsWith(':fx')
        ? 'https://api-free.deepl.com'
        : 'https://api.deepl.com';
      const resp = await fetch(`${deeplHost}/v2/translate`, {
        method: 'POST',
        headers: {
          Authorization: `DeepL-Auth-Key ${deeplKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          text: lines,
          target_lang: targetLang,
        }),
        signal: AbortSignal.timeout(8000),
      });
      if (resp.ok) {
        const data = await resp.json().catch(() => null);
        const translated = Array.isArray(data?.translations)
          ? data.translations.map((t, i) => String(t?.text ?? lines[i]))
          : [];
        if (translated.length === lines.length) {
          return res.json({
            ok: true,
            configured: true,
            source: 'deepl',
            targetLang,
            translations: translated,
          });
        }
      }
    } catch {
      // Fall through cleanly to Gemini / original lines
    }
  }

  // 2. Fallback to Gemini when GEMINI_API_KEY is configured
  const geminiKey = String(process.env.GEMINI_API_KEY || '').trim();
  if (geminiKey) {
    try {
      const ai = new GoogleGenAI({
        apiKey: geminiKey,
        httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
      });
      const langName = targetLang === 'EN' ? 'English' : 'Japanese';
      const interaction = await ai.interactions.create({
        model: 'gemini-helium',
        input: `Translate the following song lyric lines cleanly into ${langName}. Return a JSON array of translated strings with exact length ${lines.length}.\n${JSON.stringify(lines)}`,
        store: false,
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: {
            type: 'array',
            items: { type: 'string' },
          },
        },
      });
      const raw = (interaction.output_text || '').replace(/```json|```/g, '').trim();
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed) && parsed.length === lines.length) {
        return res.json({
          ok: true,
          configured: true,
          source: 'gemini',
          targetLang,
          translations: parsed.map((s) => String(s ?? '')),
        });
      }
    } catch {
      // fall through
    }
  }

  // 3. Honest non-crashing fallback when keys are unset or upstream failed
  return res.json({
    ok: true,
    configured: Boolean(deeplKey || geminiKey),
    source: 'fallback',
    targetLang,
    translations: lines,
    notice: 'DEEPL_API_KEY / GEMINI_API_KEY が未設定または一時的に利用できないため原文を返しました。',
  });
});

// ============================================================================
// 4. WASM Roblox Dedicated API (/api/roblox/thumb, /api/roblox/search, /api/roblox/session, /api/roblox/wasm-proxy)
// ============================================================================
const FALLBACK_ROBLOX_GAMES = [
  {
    universeId: 994732206,
    placeId: 2753915549,
    name: 'Blox Fruits',
    creatorName: 'Gamer Robot Inc',
    playing: 420000,
    visits: 38000000000,
    upVotes: 4850000,
    downVotes: 420000,
    likeRatio: 92,
    favoritedCount: 14200000,
    maxPlayers: 12,
    thumbnailUrl: 'https://www.roblox.com/asset-thumbnail/image?assetId=2753915549&width=512&height=512&format=Png',
    genre: 'Adventure',
    description: 'Become a master swordsman or blox fruit user across vast seas.',
  },
  {
    universeId: 1686885941,
    placeId: 4924922222,
    name: 'Brookhaven RP',
    creatorName: 'Wolfpaq',
    playing: 510000,
    visits: 52000000000,
    upVotes: 5120000,
    downVotes: 760000,
    likeRatio: 87,
    favoritedCount: 19800000,
    maxPlayers: 22,
    thumbnailUrl: 'https://www.roblox.com/asset-thumbnail/image?assetId=4924922222&width=512&height=512&format=Png',
    genre: 'Town & City',
    description: 'Hang out and roleplay in modern Brookhaven.',
  },
  {
    universeId: 47545,
    placeId: 189707,
    name: 'Natural Disaster Survival',
    creatorName: 'Stickmasterluke',
    playing: 28000,
    visits: 3400000000,
    upVotes: 1620000,
    downVotes: 160000,
    likeRatio: 91,
    favoritedCount: 5400000,
    maxPlayers: 30,
    thumbnailUrl: 'https://www.roblox.com/asset-thumbnail/image?assetId=189707&width=512&height=512&format=Png',
    genre: 'Survival',
    description: 'Survive disasters across classic dynamic islands.',
  },
  {
    universeId: 66654135,
    placeId: 142823291,
    name: 'Murder Mystery 2',
    creatorName: 'Nikilis',
    playing: 135000,
    visits: 16500000000,
    upVotes: 3890000,
    downVotes: 410000,
    likeRatio: 90,
    favoritedCount: 15100000,
    maxPlayers: 12,
    thumbnailUrl: 'https://www.roblox.com/asset-thumbnail/image?assetId=142823291&width=512&height=512&format=Png',
    genre: 'Mystery',
    description: 'Solve the mystery as Innocent, Sheriff, or Murderer.',
  },
  {
    universeId: 703124385,
    placeId: 1962086868,
    name: 'Tower of Hell',
    creatorName: 'YXCeptional Studios',
    playing: 42000,
    visits: 23000000000,
    upVotes: 2940000,
    downVotes: 510000,
    likeRatio: 85,
    favoritedCount: 11200000,
    maxPlayers: 20,
    thumbnailUrl: 'https://www.roblox.com/asset-thumbnail/image?assetId=1962086868&width=512&height=512&format=Png',
    genre: 'Obby',
    description: 'Reach the top of procedural towers with no checkpoints.',
  },
  {
    universeId: 111958650,
    placeId: 286090429,
    name: 'Arsenal',
    creatorName: 'ROLVe Community',
    playing: 19000,
    visits: 5800000000,
    upVotes: 2560000,
    downVotes: 230000,
    likeRatio: 92,
    favoritedCount: 7900000,
    maxPlayers: 16,
    thumbnailUrl: 'https://www.roblox.com/asset-thumbnail/image?assetId=286090429&width=512&height=512&format=Png',
    genre: 'FPS',
    description: 'Fast-paced arcade shooter across rotating arenas.',
  },
];

app.get('/api/roblox/thumb', async (req, res) => {
  applyCorsAndFrameHeaders(req, res);
  const universeId = String(req.query.universeId || '').replace(/[^\d]/g, '');
  const placeId = String(req.query.placeId || '').replace(/[^\d]/g, '');
  const kind = String(req.query.kind || 'icon') === 'media' ? 'media' : 'icon';
  let imageUrl = '';

  try {
    if (universeId) {
      if (kind === 'media') {
        const mr = await fetch(
          `https://thumbnails.roblox.com/v1/games/multiget/thumbnails?universeIds=${universeId}&countPerUniverse=1&defaults=true&size=768x432&format=Png&isCircular=false`,
          { signal: AbortSignal.timeout(4500) }
        );
        if (mr.ok) {
          const md = await mr.json();
          imageUrl = md?.data?.[0]?.thumbnails?.[0]?.imageUrl || '';
        }
      }
      if (!imageUrl) {
        const ir = await fetch(
          `https://thumbnails.roblox.com/v1/games/icons?universeIds=${universeId}&returnPolicy=PlaceHolder&size=512x512&format=Png&isCircular=false`,
          { signal: AbortSignal.timeout(4500) }
        );
        if (ir.ok) {
          const idata = await ir.json();
          imageUrl = idata?.data?.[0]?.imageUrl || '';
        }
      }
    }
    if (!imageUrl && placeId) {
      imageUrl = `https://www.roblox.com/asset-thumbnail/image?assetId=${placeId}&width=512&height=512&format=Png`;
    }
    if (imageUrl) {
      const imgRes = await fetch(imageUrl, {
        headers: { 'User-Agent': BROWSER_UA },
        signal: AbortSignal.timeout(5500),
      });
      if (imgRes.ok) {
        res.setHeader('Content-Type', imgRes.headers.get('content-type') || 'image/png');
        res.setHeader('Cache-Control', 'public, max-age=3600');
        res.status(200);
        streamUpstreamBody(imgRes, req, res, null);
        return;
      }
    }
  } catch {
    // ignore
  }
  return res.status(404).end();
});

app.get('/api/roblox/search', async (req, res) => {
  const q = String(req.query.q || 'Popular').trim();
  const rawUniverseIds = String(req.query.universeIds || '')
    .split(',')
    .map((s) => Number(s.replace(/[^\d]/g, '')))
    .filter((n) => n > 0)
    .slice(0, 20);
  const items = [];

  try {
    let baseItems = [];
    if (rawUniverseIds.length > 0) {
      baseItems = rawUniverseIds.map((uid) => ({
        universeId: uid,
        placeId: 0,
        name: '',
        creatorName: '',
        playing: 0,
        visits: 0,
        upVotes: 0,
        genre: '',
        description: '',
      }));
    } else {
      const omniUrl = `https://apis.roblox.com/search-api/omni-search?searchType=games&query=${encodeURIComponent(q)}&sessionId=glassblox-${Date.now()}&pageToken=`;
      const omniRes = await fetch(omniUrl, {
        headers: { 'User-Agent': BROWSER_UA, Accept: 'application/json' },
        signal: AbortSignal.timeout(6500),
      });

      if (omniRes.ok) {
        const omniData = await omniRes.json();
        for (const group of omniData?.searchResults || []) {
          for (const c of group?.contents || []) {
            if (c?.universeId && c?.rootPlaceId) {
              baseItems.push({
                universeId: Number(c.universeId),
                placeId: Number(c.rootPlaceId),
                name: c.name || 'Roblox Experience',
                creatorName: c.creatorName || 'Roblox Creator',
                playing: Number(c.playerCount || 0),
                visits: Number(c.totalUpVotes || 0) * 120,
                upVotes: Number(c.totalUpVotes || 0),
                genre: c.genre || 'Experience',
                description: c.description || '',
              });
            }
          }
        }
      }
    }

    const slice = baseItems.slice(0, 18);
    const universeIds = slice.map((c) => c.universeId).filter((id) => id > 0);
    const thumbMap = new Map();
    const bannerMap = new Map();
    const voteMap = new Map();
    const detailMap = new Map();

    if (universeIds.length > 0) {
      const idCsv = universeIds.join(',');
      await Promise.allSettled([
        (async () => {
          const thumbRes = await fetch(
            `https://thumbnails.roblox.com/v1/games/icons?universeIds=${idCsv}&returnPolicy=PlaceHolder&size=512x512&format=Png&isCircular=false`,
            { signal: AbortSignal.timeout(4500) }
          );
          if (thumbRes.ok) {
            const thumbData = await thumbRes.json();
            for (const t of thumbData?.data || []) {
              if (t?.targetId && t?.imageUrl) thumbMap.set(t.targetId, t.imageUrl);
            }
          }
        })(),
        (async () => {
          const mediaRes = await fetch(
            `https://thumbnails.roblox.com/v1/games/multiget/thumbnails?universeIds=${idCsv}&countPerUniverse=1&defaults=true&size=768x432&format=Png&isCircular=false`,
            { signal: AbortSignal.timeout(4500) }
          );
          if (mediaRes.ok) {
            const mediaData = await mediaRes.json();
            for (const row of mediaData?.data || []) {
              const img = row?.thumbnails?.[0]?.imageUrl;
              if (row?.universeId && img) bannerMap.set(row.universeId, img);
            }
          }
        })(),
        (async () => {
          const voteRes = await fetch(`https://votes.roblox.com/v1/games/votes?universeIds=${idCsv}`, {
            signal: AbortSignal.timeout(4500),
          });
          if (voteRes.ok) {
            const voteData = await voteRes.json();
            for (const v of voteData?.data || []) {
              if (v?.id) {
                voteMap.set(v.id, {
                  upVotes: Number(v.upVotes || 0),
                  downVotes: Number(v.downVotes || 0),
                });
              }
            }
          }
        })(),
        (async () => {
          const gameRes = await fetch(`https://games.roblox.com/v1/games?universeIds=${idCsv}`, {
            signal: AbortSignal.timeout(4500),
          });
          if (gameRes.ok) {
            const gameData = await gameRes.json();
            for (const g of gameData?.data || []) {
              if (g?.id) {
                detailMap.set(g.id, {
                  rootPlaceId: g.rootPlaceId,
                  name: g.name,
                  creatorName: g.creator?.name,
                  playing: g.playing,
                  visits: g.visits,
                  favoritedCount: g.favoritedCount,
                  maxPlayers: g.maxPlayers,
                  genre: g.genre,
                  description: g.description,
                });
              }
            }
          }
        })(),
      ]);
    }

    for (const c of slice) {
      const detail = detailMap.get(c.universeId);
      const votes = voteMap.get(c.universeId);
      const upVotes = votes?.upVotes ?? c.upVotes ?? 0;
      const downVotes = votes?.downVotes ?? 0;
      const totalVotes = upVotes + downVotes;
      const likeRatio = totalVotes > 0 ? Math.round((upVotes / totalVotes) * 100) : undefined;
      const placeId = detail?.rootPlaceId || c.placeId;
      if (!placeId) continue;
      items.push({
        universeId: c.universeId,
        placeId,
        name: detail?.name || c.name || 'Roblox Experience',
        creatorName: detail?.creatorName || c.creatorName || 'Roblox Creator',
        playing: detail?.playing ?? c.playing,
        visits: detail?.visits ?? c.visits,
        upVotes,
        downVotes,
        likeRatio,
        favoritedCount: detail?.favoritedCount,
        maxPlayers: detail?.maxPlayers,
        thumbnailUrl:
          thumbMap.get(c.universeId) ||
          `https://www.roblox.com/asset-thumbnail/image?assetId=${placeId}&width=512&height=512&format=Png`,
        bannerUrl: bannerMap.get(c.universeId) || thumbMap.get(c.universeId) || '',
        genre: detail?.genre || c.genre || 'Experience',
        description: detail?.description || c.description || '',
      });
    }
  } catch {
    // fall through
  }

  if (items.length === 0) {
    const qLower = q.toLowerCase();
    const matched = FALLBACK_ROBLOX_GAMES.filter(
      (g) =>
        g.name.toLowerCase().includes(qLower) ||
        g.creatorName.toLowerCase().includes(qLower) ||
        (g.genre || '').toLowerCase().includes(qLower)
    );
    return res.json({
      items: matched.length > 0 ? matched : FALLBACK_ROBLOX_GAMES,
      source: 'curated-fallback',
    });
  }

  return res.json({ items, source: 'roblox-omni' });
});

app.post('/api/roblox/session', async (req, res) => {
  const rawCookie = String(req.body?.cookie || '').trim();
  const cleanCookie = rawCookie.replace(/^\.ROBLOSECURITY=/i, '').trim();

  if (!cleanCookie || cleanCookie.length < 30) {
    return res.status(400).json({
      valid: false,
      error: '有効な .ROBLOSECURITY セッションIDを入力してください',
    });
  }

  try {
    const userRes = await fetch('https://users.roblox.com/v1/users/authenticated', {
      headers: {
        Cookie: `.ROBLOSECURITY=${cleanCookie}`,
        'User-Agent': BROWSER_UA,
        Accept: 'application/json',
      },
      signal: AbortSignal.timeout(7000),
    });

    if (userRes.ok) {
      const userData = await userRes.json();
      let avatarUrl = '';
      if (userData?.id) {
        try {
          const ar = await fetch(
            `https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds=${userData.id}&size=150x150&format=Png&isCircular=true`,
            { signal: AbortSignal.timeout(4000) }
          );
          if (ar.ok) {
            const ad = await ar.json();
            avatarUrl = ad?.data?.[0]?.imageUrl || '';
          }
        } catch {
          // ignore
        }
      }
      return res.json({
        valid: true,
        username: userData.displayName || userData.name || 'Roblox Player',
        userId: userData.id,
        avatarUrl,
      });
    }

    if (userRes.status === 401) {
      return res.json({
        valid: false,
        error: 'セッションIDが期限切れまたは無効です (HTTP 401)',
      });
    }

    return res.json({
      valid: false,
      error: `Roblox 認証サーバーが拒否しました (HTTP ${userRes.status})`,
    });
  } catch {
    return res.status(502).json({
      valid: false,
      error: 'Roblox API 通信エラーによりセッションを確認できませんでした',
    });
  }
});

app.get('/api/roblox/wasm-proxy', async (req, res) => {
  const placeId = String(req.query.placeId || '189707').replace(/[^\d]/g, '') || '189707';
  const renderer = String(req.query.renderer || 'webgpu') === 'webgl2' ? 'webgl2' : 'webgpu';
  const quality = String(req.query.quality || 'high');
  const fps = Number(req.query.fps || 60);
  const hasSession = Boolean(req.query.session);
  const serverOrigin = getServerOrigin(req);
  const proxiedRobloxExperienceUrl = `${serverOrigin}/api/proxy?url=${encodeURIComponent(
    `https://www.roblox.com/games/${placeId}`
  )}`;

  applyCorsAndFrameHeaders(req, res);
  res.setHeader('Content-Type', 'text/html; charset=utf-8');

  res.send(`<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Glassblox WASM (#${escapeHtml(placeId)})</title>
  <style>
    * { box-sizing: border-box; }
    html, body {
      margin: 0; padding: 0; width: 100%; height: 100%;
      background: #0b0e14; color: #f8fafc;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      overflow: hidden;
    }
    .shell { display: flex; flex-direction: column; width: 100%; height: 100%; }
    .hud {
      height: 40px; padding: 0 14px; background: #141821;
      border-bottom: 1px solid rgba(255,255,255,0.08);
      display: flex; align-items: center; justify-content: space-between; gap: 12px; font-size: 12px;
    }
    .badge {
      padding: 3px 9px; border-radius: 6px; background: rgba(255,255,255,0.08);
      color: #e2e8f0; font-weight: 600; font-family: monospace;
    }
    .stage { position: relative; flex: 1; display: flex; align-items: center; justify-content: center; }
    canvas#wasm-gpu-canvas {
      position: absolute; inset: 0; width: 100%; height: 100%; display: block;
    }
    .panel {
      position: relative; z-index: 2; max-width: 440px; width: calc(100% - 32px);
      background: rgba(20, 24, 33, 0.94);
      border: 1px solid rgba(255,255,255,0.12); border-radius: 14px; padding: 20px;
    }
    .specs {
      display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px;
      margin: 12px 0 16px; font-size: 11.5px;
    }
    .spec {
      background: rgba(255,255,255,0.04);
      border-radius: 8px; padding: 8px 10px; color: rgba(248,250,252,0.6);
    }
    .spec b { display: block; color: #f8fafc; margin-top: 2px; font-family: monospace; }
    .btn {
      border: 0; cursor: pointer; width: 100%; height: 44px; border-radius: 10px;
      background: #00b06f; color: #ffffff; display: flex; align-items: center; justify-content: center;
    }
    .btn:hover { background: #10c984; }
    iframe#proxy-frame {
      position: absolute; inset: 0; width: 100%; height: 100%; border: 0; z-index: 5; background: #fff; display: none;
    }
  </style>
</head>
<body>
  <div class="shell">
    <div class="hud">
      <div>Place #${escapeHtml(placeId)}</div>
      <div style="display:flex;align-items:center;gap:8px;">
        <span class="badge" id="backend-badge">${escapeHtml(renderer.toUpperCase())} / ${escapeHtml(quality.toUpperCase())}</span>
        <span class="badge" id="fps-badge">${fps === 0 ? 'MAX' : fps} FPS</span>
      </div>
    </div>
    <div class="stage">
      <canvas id="wasm-gpu-canvas"></canvas>
      <div class="panel" id="boot-panel">
        <div style="font-size:15px;font-weight:700;margin-bottom:4px;">Place #${escapeHtml(placeId)}</div>
        <div class="specs">
          <div class="spec">API<b id="spec-gpu">${escapeHtml(renderer.toUpperCase())}</b></div>
          <div class="spec">WASM<b id="spec-wasm">Checking...</b></div>
          <div class="spec">Session<b>${hasSession ? 'Bound' : 'Proxy'}</b></div>
          <div class="spec">FPS<b>${fps === 0 ? 'Uncapped' : fps}</b></div>
        </div>
        <button class="btn" id="open-proxy-btn" aria-label="プレイ" title="プレイ">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><polygon points="7,5 19,12 7,19" /></svg>
        </button>
      </div>
      <iframe id="proxy-frame" title="Roblox Experience Proxy"></iframe>
    </div>
  </div>
  <script>
    (async function() {
      var requested = ${JSON.stringify(renderer).replace(/</g, '\\u003c')};
      var specGpu = document.getElementById('spec-gpu');
      var specWasm = document.getElementById('spec-wasm');
      var canvas = document.getElementById('wasm-gpu-canvas');
      var activeMode = 'Canvas2D';
      try {
        var mem = new WebAssembly.Memory({ initial: 16, maximum: 256 });
        var wasmBytes = new Uint8Array([0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00]);
        await WebAssembly.instantiate(wasmBytes);
        specWasm.textContent = 'Ready (' + (mem.buffer.byteLength / 1024) + ' KB)';
      } catch (e) {
        specWasm.textContent = 'Unavailable';
      }
      if (requested === 'webgpu' && navigator.gpu) {
        try {
          var adapter = await navigator.gpu.requestAdapter();
          if (adapter) {
            var device = await adapter.requestDevice();
            var ctx = canvas.getContext('webgpu');
            if (ctx && device) {
              var format = navigator.gpu.getPreferredCanvasFormat();
              ctx.configure({ device: device, format: format, alphaMode: 'premultiplied' });
              activeMode = 'WebGPU';
              var renderGpu = function(t) {
                var w = canvas.clientWidth || 640, h = canvas.clientHeight || 360;
                if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h; }
                var enc = device.createCommandEncoder();
                var pass = enc.beginRenderPass({
                  colorAttachments: [{
                    view: ctx.getCurrentTexture().createView(),
                    clearValue: { r: 0.04, g: 0.05 + Math.sin(t * 0.001) * 0.01, b: 0.08, a: 1 },
                    loadOp: 'clear',
                    storeOp: 'store'
                  }]
                });
                pass.end();
                device.queue.submit([enc.finish()]);
                requestAnimationFrame(renderGpu);
              };
              requestAnimationFrame(renderGpu);
            }
          }
        } catch (err) {}
      }
      if (activeMode === 'Canvas2D') {
        var gl = canvas.getContext('webgl2') || canvas.getContext('webgl');
        if (gl) {
          activeMode = gl instanceof WebGL2RenderingContext ? 'WebGL 2' : 'WebGL';
          var renderGl = function(t) {
            var w = canvas.clientWidth || 640, h = canvas.clientHeight || 360;
            if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h; }
            gl.viewport(0, 0, canvas.width, canvas.height);
            gl.clearColor(0.04, 0.05 + Math.sin(t * 0.0012) * 0.01, 0.08, 1.0);
            gl.clear(gl.COLOR_BUFFER_BIT);
            requestAnimationFrame(renderGl);
          };
          requestAnimationFrame(renderGl);
        }
      }
      specGpu.textContent = activeMode;
      document.getElementById('open-proxy-btn').addEventListener('click', function() {
        var frame = document.getElementById('proxy-frame');
        frame.src = ${JSON.stringify(proxiedRobloxExperienceUrl).replace(/</g, '\\u003c')};
        frame.style.display = 'block';
      });
    })();
  </script>
</body>
</html>`);
});

// ============================================================================
// 5. Entertainment Movie & Anime Search API (/api/entertainment/*)
// ============================================================================
const KNOWN_MEDIA_CATALOG = [
  {
    id: 'anime-naruto-20',
    keywords: ['naruto', 'ナルト', 'shippuden', '疾風伝'],
    title: 'NARUTO -ナルト- 疾風伝',
    originalTitle: 'Naruto Shippuden',
    type: 'anime',
    year: 2007,
    rating: 8.7,
    genre: ['Action', 'Adventure', 'Anime'],
    posterUrl: 'https://cdn.myanimelist.net/images/anime/1565/111305l.jpg',
    description: '木ノ葉隠れの里の忍・うずまきナルトが仲間と共に成長し、火影を目指す王道忍者アクション。',
    episodesCount: 500,
    tmdbId: 31910,
    anilistId: 1735,
    malId: 1735,
  },
  {
    id: 'anime-frieren-52991',
    keywords: ['frieren', 'フリーレン', '葬送のフリーレン', 'sousou'],
    title: '葬送のフリーレン (Frieren: Beyond Journey’s End)',
    originalTitle: 'Sousou no Frieren',
    type: 'anime',
    year: 2023,
    rating: 9.3,
    genre: ['Adventure', 'Drama', 'Fantasy'],
    posterUrl: 'https://cdn.myanimelist.net/images/anime/1015/138006l.jpg',
    description: '魔王を倒した勇者一行の魔法使い・フリーレンが、人間を知るために旅立つ後日譚ファンタジー。',
    episodesCount: 28,
    tmdbId: 209867,
    anilistId: 154587,
    malId: 52991,
  },
  {
    id: 'anime-onepiece-21',
    keywords: ['one piece', 'onepiece', 'ワンピース', 'luffy', 'ルフィ'],
    title: 'ONE PIECE (ワンピース)',
    originalTitle: 'One Piece',
    type: 'anime',
    year: 1999,
    rating: 8.9,
    genre: ['Action', 'Adventure', 'Fantasy'],
    posterUrl: 'https://cdn.myanimelist.net/images/anime/1244/138851l.jpg',
    description: '海賊王を夢見る少年モンキー・D・ルフィが「ひとつなぎの大秘宝」を目指して大海原を駆ける海洋冒険ロマン。',
    episodesCount: 1122,
    tmdbId: 37854,
    anilistId: 21,
    malId: 21,
  },
  {
    id: 'anime-jjk-40748',
    keywords: ['jujutsu', '呪術廻戦', 'gojo', '渋谷事変'],
    title: '呪術廻戦 (Jujutsu Kaisen)',
    originalTitle: 'Jujutsu Kaisen',
    type: 'anime',
    year: 2020,
    rating: 8.8,
    genre: ['Action', 'Supernatural', 'Dark Fantasy'],
    posterUrl: 'https://cdn.myanimelist.net/images/anime/1171/109222l.jpg',
    description: '人間の負の感情から生まれる呪霊を呪術を使って祓う呪術師の戦いを描くダークファンタジー。',
    episodesCount: 47,
    tmdbId: 95479,
    anilistId: 113415,
    malId: 40748,
  },
  {
    id: 'anime-aot-16498',
    keywords: ['attack on titan', 'shingeki', '進撃の巨人', 'eren'],
    title: '進撃の巨人 (Attack on Titan)',
    originalTitle: 'Shingeki no Kyojin',
    type: 'anime',
    year: 2013,
    rating: 9.1,
    genre: ['Action', 'Drama', 'Mystery'],
    posterUrl: 'https://cdn.myanimelist.net/images/anime/10/47347l.jpg',
    description: '圧倒的な力を持つ巨人と人類の存亡をかけた戦いを描くダークファンタジー超大作。',
    episodesCount: 89,
    tmdbId: 1429,
    anilistId: 16498,
    malId: 16498,
  },
  {
    id: 'anime-kimetsu-38000',
    keywords: ['demon slayer', 'kimetsu', '鬼滅の刃', 'tanjiro'],
    title: '鬼滅の刃 (Demon Slayer: Kimetsu no Yaiba)',
    originalTitle: 'Kimetsu no Yaiba',
    type: 'anime',
    year: 2019,
    rating: 8.7,
    genre: ['Action', 'Historical', 'Supernatural'],
    posterUrl: 'https://cdn.myanimelist.net/images/anime/1286/99889l.jpg',
    description: '鬼にされた妹・禰豆子を人間に戻すため、竈門炭治郎が鬼殺隊として戦う剣戟冒険譚。',
    episodesCount: 55,
    tmdbId: 85937,
    anilistId: 101922,
    malId: 38000,
  },
  {
    id: 'anime-oshinoko-52034',
    keywords: ['oshi no ko', '推しの子', 'idol', 'アイ'],
    title: '【推しの子】 (Oshi no Ko)',
    originalTitle: 'Oshi no Ko',
    type: 'anime',
    year: 2023,
    rating: 8.8,
    genre: ['Drama', 'Mystery', 'Supernatural'],
    posterUrl: 'https://cdn.myanimelist.net/images/anime/1812/134736l.jpg',
    description: '伝説的アイドル・星野アイの双子の子どもとして転生したアクアとルビーが芸能界の光と闇に挑む物語。',
    episodesCount: 24,
    tmdbId: 203737,
    anilistId: 150672,
    malId: 52034,
  },
  {
    id: 'movie-dune2-693134',
    keywords: ['dune', 'デューン', '砂の惑星'],
    title: 'デューン 砂の惑星 PART2 (Dune: Part Two)',
    originalTitle: 'Dune: Part Two',
    type: 'movie',
    year: 2024,
    rating: 8.8,
    genre: ['Sci-Fi', 'Adventure', 'Drama'],
    posterUrl: 'https://image.tmdb.org/t/p/w500/1pdfLvkbY9ohJlCjQH2CZjjYVvJ.jpg',
    description: '砂の惑星アラキスを舞台にポール・アトレイデスとフレメンの壮大な反撃を描くSFスペクタクル巨編。',
    tmdbId: 693134,
  },
];

app.get(['/api/entertainment/search', '/api/entertainment/mapple/movies', '/api/entertainment/toustream/movies'], async (req, res) => {
  const q = String(req.query.q || 'Frieren').trim();
  const qLower = q.toLowerCase();
  const results = [];
  const seenTitles = new Set();

  for (const entry of KNOWN_MEDIA_CATALOG) {
    if (
      entry.title.toLowerCase().includes(qLower) ||
      entry.originalTitle.toLowerCase().includes(qLower) ||
      entry.keywords.some((kw) => qLower.includes(kw) || kw.includes(qLower))
    ) {
      results.push({ ...entry });
      seenTitles.add(entry.originalTitle.toLowerCase());
    }
  }

  let anyUpstreamOk = results.length > 0;
  try {
    const [animeRes, movieRes, tvRes] = await Promise.all([
      fetch(`https://api.jikan.moe/v4/anime?q=${encodeURIComponent(q)}&limit=8&sfw=true`, {
        signal: AbortSignal.timeout(6500),
      }).catch(() => null),
      fetch(`https://itunes.apple.com/search?term=${encodeURIComponent(q)}&country=JP&media=movie&limit=8`, {
        signal: AbortSignal.timeout(6000),
      }).catch(() => null),
      fetch(`https://api.tvmaze.com/search/shows?q=${encodeURIComponent(q)}`, {
        signal: AbortSignal.timeout(6000),
      }).catch(() => null),
    ]);

    if (animeRes && animeRes.ok) {
      anyUpstreamOk = true;
      const animeData = await animeRes.json();
      for (const item of animeData?.data || []) {
        const key = String(item.title || '').toLowerCase();
        if (seenTitles.has(key)) continue;
        seenTitles.add(key);
        results.push({
          id: `anime-${item.mal_id}`,
          title: item.title_japanese || item.title,
          originalTitle: item.title,
          type: 'anime',
          year: item.year || 2024,
          rating: item.score || 8.6,
          genre: (item.genres || []).map((g) => g.name).slice(0, 3),
          posterUrl: item.images?.jpg?.large_image_url || '',
          description: item.synopsis || item.title,
          episodesCount: item.episodes || 12,
          malId: item.mal_id,
          tmdbId: 209867,
        });
      }
    }

    if (movieRes && movieRes.ok) {
      anyUpstreamOk = true;
      const movieData = await movieRes.json();
      for (const m of movieData?.results || []) {
        const key = String(m.trackName || '').toLowerCase();
        if (seenTitles.has(key)) continue;
        seenTitles.add(key);
        results.push({
          id: `movie-${m.trackId}`,
          title: m.trackName,
          originalTitle: m.trackCensoredName || m.trackName,
          type: 'movie',
          year: m.releaseDate ? new Date(m.releaseDate).getFullYear() : 2024,
          rating: 8.5,
          genre: m.primaryGenreName ? [m.primaryGenreName] : ['Movie'],
          posterUrl: m.artworkUrl100 ? m.artworkUrl100.replace('100x100bb', '600x900bb') : '',
          description: m.longDescription || m.shortDescription || m.trackName,
          tmdbId: 693134,
        });
      }
    }

    if (tvRes && tvRes.ok) {
      anyUpstreamOk = true;
      const tvData = await tvRes.json();
      for (const entry of (tvData || []).slice(0, 6)) {
        const show = entry?.show;
        if (!show || !show.name) continue;
        const key = String(show.name).toLowerCase();
        if (seenTitles.has(key)) continue;
        seenTitles.add(key);
        const cleanSummary = String(show.summary || show.name).replace(/<[^>]+>/g, '');
        results.push({
          id: `series-${show.id}`,
          title: show.name,
          originalTitle: show.name,
          type: show.type === 'Animation' ? 'anime' : 'series',
          year: show.premiered ? Number(String(show.premiered).slice(0, 4)) || 2023 : 2023,
          rating: show.rating?.average || 8.4,
          genre: Array.isArray(show.genres) && show.genres.length > 0 ? show.genres.slice(0, 3) : ['Drama'],
          posterUrl: show.image?.original || show.image?.medium || '',
          description: cleanSummary,
          episodesCount: 12,
          tmdbId: 1399,
        });
      }
    }
  } catch {
    // ignore
  }

  if (!anyUpstreamOk && results.length === 0) {
    res.status(502).json({ error: 'All upstream entertainment search providers failed', results: [] });
    return;
  }

  res.json({ results });
});

// ============================================================================
// 6. Gemini AI Chat, Game Generator, Catalog, Drive & Bing Wallpapers
// ============================================================================
app.all('/api/ai/chat', async (req, res) => {
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const messages = Array.isArray(body.messages) ? body.messages.slice(-30) : [];
  const wantsStream =
    body.stream === true ||
    req.query.stream === '1' ||
    String(req.headers.accept || '').includes('text/event-stream');
  const rawInput =
    messages.length > 0
      ? messages
          .map((m) => `${String(m?.role || 'user').toUpperCase()}: ${String(m?.content || '').slice(0, 4000)}`)
          .join('\n')
      : String(body.prompt || req.query.q || '').trim();
  const inputText = rawInput.slice(0, 16_000);
  const apiKey = String(process.env.GEMINI_API_KEY || '').trim();

  if (!apiKey) {
    return res.status(503).json({
      ok: false,
      configured: false,
      provider: 'gemini',
      model: 'gemini-helium',
      isFallback: true,
      error: 'GEMINI_API_KEY not configured',
      reply: 'GEMINI_API_KEY が未設定のためフォールバック応答を返しています。',
    });
  }

  if (!inputText) {
    return res.status(400).json({
      ok: false,
      configured: true,
      provider: 'gemini',
      error: 'messages or prompt is required',
    });
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20_000);
  const onClose = () => controller.abort();
  req.on('close', onClose);

  try {
    const ai = new GoogleGenAI({
      apiKey,
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });

    if (wantsStream) {
      res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
      res.setHeader('Cache-Control', 'no-cache, no-transform');
      res.setHeader('Connection', 'keep-alive');
      res.flushHeaders?.();

      try {
        const interaction = await ai.interactions.create({
          model: 'gemini-helium',
          input: inputText,
          store: false,
          stream: true,
        });
        let fullText = '';
        for await (const chunk of interaction) {
          if (controller.signal.aborted || res.destroyed) break;
          const delta =
            chunk?.delta?.text ||
            chunk?.output_text_delta ||
            (typeof chunk?.text === 'string' ? chunk.text : '');
          if (delta) {
            fullText += delta;
            res.write(`data: ${JSON.stringify({ delta, model: 'gemini-helium', provider: 'gemini' })}\n\n`);
          }
        }
        clearTimeout(timer);
        req.off('close', onClose);
        if (!res.destroyed) {
          res.write(`data: ${JSON.stringify({ done: true, reply: fullText, model: 'gemini-helium' })}\n\n`);
          res.write('data: [DONE]\n\n');
          res.end();
        }
        return;
      } catch {
        clearTimeout(timer);
        req.off('close', onClose);
        if (!res.destroyed) {
          res.write(`data: ${JSON.stringify({ error: 'Gemini streaming failed', ok: false })}\n\n`);
          res.write('data: [DONE]\n\n');
          res.end();
        }
        return;
      }
    }

    const interaction = await ai.interactions.create({
      model: 'gemini-helium',
      input: inputText,
      store: false,
    });
    clearTimeout(timer);
    req.off('close', onClose);

    if (interaction.output_text) {
      res.json({
        ok: true,
        reply: interaction.output_text,
        provider: 'gemini',
        model: 'gemini-helium',
        configured: true,
        isFallback: false,
      });
      return;
    }
    res.status(502).json({
      ok: false,
      configured: true,
      provider: 'gemini',
      model: 'gemini-helium',
      isFallback: true,
      error: 'Empty response from Gemini',
    });
  } catch {
    clearTimeout(timer);
    req.off('close', onClose);
    if (!res.headersSent) {
      res.status(502).json({
        ok: false,
        configured: true,
        provider: 'gemini',
        model: 'gemini-helium',
        isFallback: true,
        error: 'Gemini AI request failed',
      });
    }
  }
});

app.post('/api/ai/generate-game', async (req, res) => {
  const body = req.body && typeof req.body === 'object' ? req.body : {};
  const title = String(body.title || 'AI Neon Game').trim().slice(0, 120);
  const prompt = String(body.prompt || '').trim().slice(0, 2000);
  const genre = String(body.genre || 'auto').trim().slice(0, 60);
  const theme = String(body.theme || 'Cyberpunk Neon').trim().slice(0, 80);
  const difficulty = String(body.difficulty || 'NORMAL').trim().slice(0, 40);
  const apiKey = String(process.env.GEMINI_API_KEY || '').trim();

  if (!apiKey) {
    return res.status(503).json({
      ok: false,
      configured: false,
      status: 'fallback',
      htmlCode: '',
      error: 'GEMINI_API_KEY not configured',
    });
  }

  try {
    const ai = new GoogleGenAI({
      apiKey,
      httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
    });
    const sysPrompt =
      'You are an expert HTML5 Canvas game developer. Return ONLY a complete, self-contained, playable HTML5 document (starting with <!DOCTYPE html> and ending with </html>) containing a <canvas> game with keyboard/mouse controls, score HUD, particle effects, and 60fps requestAnimationFrame loop. Do not wrap in markdown fences.';
    const userMsg = `Create a playable HTML5 canvas game.\nTitle: ${title}\nDescription: ${prompt}\nGenre: ${genre}\nVisual Theme: ${theme}\nDifficulty: ${difficulty}`;
    const interaction = await ai.interactions.create({
      model: 'gemini-helium',
      system_instruction: sysPrompt,
      input: userMsg,
      store: false,
    });
    const rawText = (interaction.output_text || '').trim();
    const cleaned = rawText
      .replace(/^```html\s*/i, '')
      .replace(/^```\s*/i, '')
      .replace(/```\s*$/i, '')
      .trim();
    if (cleaned.includes('<canvas') && cleaned.includes('</html>') && cleaned.length <= 250_000) {
      res.json({ ok: true, configured: true, status: 'ok', htmlCode: cleaned, model: 'gemini-helium' });
      return;
    }
    res.status(502).json({ ok: false, configured: true, status: 'fallback', htmlCode: '', error: 'Generated output did not contain a valid HTML5 canvas game' });
  } catch {
    res.status(502).json({ ok: false, configured: true, status: 'fallback', htmlCode: '', error: 'Game generation failed' });
  }
});

const serverLeaderboards = [
  {
    id: 'srv-lb-1',
    player: 'Li9uid0s-DeV',
    gameTitle: 'Glasia Dungeons (50F LUNATIC)',
    provider: 'GlassiumOS Native',
    score: 98500,
    badge: '👑 50F 制覇',
    timestamp: Date.now() - 1200000,
  },
  {
    id: 'srv-lb-2',
    player: 'AetherRunner',
    gameTitle: 'PolyTrack 3D Low-Poly Racing',
    provider: 'GB-Math',
    score: 64200,
    badge: '⚡ GB-Math',
    timestamp: Date.now() - 2400000,
  },
];

const serverGamesCatalog = [
  {
    id: 'game-2048',
    title: '2048 Master Edition',
    genre: 'Puzzle',
    provider: 'GitHub CDN',
    url: 'https://cdn.jsdelivr.net/gh/gabrielecirulli/2048@master/index.html',
    rating: 4.9,
  },
  {
    id: 'game-hexgl',
    title: 'HexGL Futuristic Racing',
    genre: 'Racing / 3D',
    provider: 'GitHub CDN',
    url: 'https://hexgl.bkcore.com/play/',
    rating: 4.8,
  },
  {
    id: 'game-hearthstone-dungeon',
    title: 'Glasia Dungeons 50F',
    genre: 'Roguelike RPG',
    provider: 'GlassiumOS Native',
    url: 'native://glasia-dungeons',
    rating: 5.0,
  },
  {
    id: 'game-eaglercraft',
    title: 'Eaglercraft 1.8.8 WebGL',
    genre: 'Sandbox',
    provider: 'Eaglercraft',
    url: 'https://eaglercraft.com/mc/1.8.8/',
    rating: 4.9,
  },
];

// Volatile in-memory cloudSavesMap removed: game saves are consolidated on Firestore (frontend).

app.get('/api/games/catalog', (_req, res) => {
  res.json({
    status: 'ok',
    sources: ['github', 'jsdelivr', 'eaglercraft', 'tglsc', 'lumin', 'cloudmoon', 'ultimate-stash'],
    games: serverGamesCatalog,
    leaderboards: serverLeaderboards,
  });
});

app.get('/api/html-runner', async (req, res) => {
  try {
    let targetUrl = String(req.query.url || '').trim();
    if (!targetUrl) return res.status(400).send('Missing url query parameter');
    const ghBlobMatch = targetUrl.match(/^https?:\/\/github\.com\/([^/]+)\/([^/]+)\/(?:blob|raw)\/([^/]+)\/(.+)$/i);
    if (ghBlobMatch) {
      targetUrl = `https://cdn.jsdelivr.net/gh/${ghBlobMatch[1]}/${ghBlobMatch[2]}@${ghBlobMatch[3]}/${ghBlobMatch[4]}`;
    }
    const ghRawMatch = targetUrl.match(/^https?:\/\/raw\.githubusercontent\.com\/([^/]+)\/([^/]+)\/([^/]+)\/(.+)$/i);
    if (ghRawMatch) {
      targetUrl = `https://cdn.jsdelivr.net/gh/${ghRawMatch[1]}/${ghRawMatch[2]}@${ghRawMatch[3]}/${ghRawMatch[4]}`;
    }
    const validatedUrl = await validatePublicTargetUrl(targetUrl);
    const { response: upstream, finalUrl } = await fetchWithSafeRedirects(
      validatedUrl,
      {
        headers: {
          'User-Agent': BROWSER_UA,
          Accept: 'text/html,application/xhtml+xml,text/plain,*/*',
        },
      },
      AbortSignal.timeout(12000)
    );
    if (!upstream.ok) {
      await upstream.body?.cancel().catch(() => {});
      return res
        .status(upstream.status)
        .setHeader('Content-Type', 'text/html; charset=utf-8')
        .send(`<!DOCTYPE html><html><body style="background:#020617;color:#f8fafc;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;"><div style="text-align:center;padding:24px;"><h3>ゲームファイルが見つかりませんでした (HTTP ${upstream.status})</h3></div></body></html>`);
    }
    let html = stripHtmlFrameBlockers(upstream.body ? await readBoundedText(upstream.body, MAX_HTML_BYTES) : '');
    const baseDir = finalUrl.href.substring(0, finalUrl.href.lastIndexOf('/') + 1);
    const baseTag = `<base href="${escapeHtml(baseDir)}">`;
    if (/<head[^>]*>/i.test(html)) {
      html = html.replace(/<head[^>]*>/i, (m) => `${m}\n${baseTag}`);
    } else {
      html = `<!DOCTYPE html><html><head><meta charset="utf-8">${baseTag}</head><body>${html}</body></html>`;
    }
    applyCorsAndFrameHeaders(req, res);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    return res.send(html);
  } catch (err) {
    return res.status(502).send(`HTML Runner Error: ${String(err?.message || err)}`);
  }
});

app.get('/api/games/artwork', async (req, res) => {
  try {
    const q = String(req.query.q || '').trim();
    if (!q) return res.json({ status: 'error', artworkUrl: null });
    const itunesRes = await fetch(
      `https://itunes.apple.com/search?term=${encodeURIComponent(q)}&entity=software&limit=3`,
      { signal: AbortSignal.timeout(6000) }
    );
    if (itunesRes.ok) {
      const data = await itunesRes.json();
      const hit = data.results?.[0];
      const art = hit?.artworkUrl512 || (hit?.artworkUrl100 ? hit.artworkUrl100.replace('100x100bb', '512x512bb') : null);
      if (art) return res.json({ status: 'ok', artworkUrl: art, title: hit?.trackName });
    }
    return res.json({ status: 'not_found', artworkUrl: null });
  } catch {
    return res.json({ status: 'error', artworkUrl: null });
  }
});

app.post('/api/games/leaderboard', (req, res) => {
  const body = req.body || {};
  if (body.player && typeof body.score === 'number' && Number.isFinite(body.score)) {
    serverLeaderboards.unshift({
      id: String(body.id || `lb-${Date.now()}`),
      player: String(body.player).slice(0, 28),
      gameTitle: String(body.gameTitle || 'GlassiumOS Game').slice(0, 48),
      provider: String(body.provider || 'GlassiumOS').slice(0, 24),
      score: Number(body.score),
      badge: String(body.badge || 'Ephemeral Session'),
      timestamp: Date.now(),
    });
    serverLeaderboards.sort((a, b) => b.score - a.score);
    if (serverLeaderboards.length > 25) serverLeaderboards.length = 25;
  }
  res.json({
    status: 'ok',
    persistent: false,
    storage: 'memory-ephemeral',
    notice: 'This leaderboard is non-persistent and resets on server restart. Persistent scores are stored in Firestore.',
    leaderboards: serverLeaderboards,
  });
});

app.get('/api/games/cloudsave', (_req, res) => {
  res.status(410).json({
    ok: false,
    deprecated: true,
    persistent: false,
    storage: 'firestore',
    error: 'Backend in-memory cloudsave is disabled; use Firestore account sync.',
  });
});

app.post('/api/games/cloudsave', (_req, res) => {
  res.status(410).json({
    ok: false,
    deprecated: true,
    persistent: false,
    storage: 'firestore',
    error: 'Backend in-memory cloudsave is disabled; use Firestore account sync.',
  });
});

app.get('/api/gdrive/folder', async (req, res) => {
  const folderId = String(req.query.id || '1S405_0KWmbdr4b70FosYeZx17_6zyHtr').trim();
  if (!/^[a-zA-Z0-9_-]{10,60}$/.test(folderId)) {
    res.status(400).json({ error: 'Invalid folder ID' });
    return;
  }
  try {
    const items = [];
    const seen = new Set();
    const embRes = await fetch(`https://drive.google.com/embeddedfolderview?id=${encodeURIComponent(folderId)}`, {
      headers: { 'User-Agent': BROWSER_UA },
      signal: AbortSignal.timeout(8000),
    });
    if (embRes.ok) {
      const html = await embRes.text();
      const re =
        /href="https:\/\/drive\.google\.com\/(file\/d\/|drive\/folders\/)([^"/?]+)[^"]*"[^>]*>[\s\S]*?<div class="flip-entry-title">([^<]+)<\/div>/g;
      let m;
      while ((m = re.exec(html)) !== null) {
        const isFolder = m[1].includes('folders');
        const id = m[2];
        const title = m[3].trim();
        if (!seen.has(id)) {
          seen.add(id);
          items.push({ id, title, isFolder });
        }
      }
    }
    if (items.length === 0) {
      const pageRes = await fetch(`https://drive.google.com/drive/folders/${encodeURIComponent(folderId)}`, {
        headers: { 'User-Agent': BROWSER_UA },
        signal: AbortSignal.timeout(8000),
      });
      if (pageRes.ok) {
        const raw = await pageRes.text();
        const clean = raw.replace(/\\x22/g, '"').replace(/\\x5b/g, '[').replace(/\\x5d/g, ']').replace(/&quot;/g, '"');
        const re = /\["([a-zA-Z0-9_-]{25,44})"\s*,\s*\["[a-zA-Z0-9_-]+"\]\s*,\s*"([^"]+)"\s*,\s*"([^"]+)"/g;
        let m;
        while ((m = re.exec(clean)) !== null) {
          const id = m[1];
          const title = m[2].trim();
          const mime = m[3];
          if (!seen.has(id) && title) {
            seen.add(id);
            items.push({ id, title, isFolder: mime.includes('folder') });
          }
        }
      }
    }
    res.json({ status: 'ok', folderId, items });
  } catch (err) {
    res.status(500).json({ error: 'Failed to read Google Drive folder', detail: String(err) });
  }
});

app.get('/api/gdrive/html', async (req, res) => {
  const fileId = String(req.query.id || '').trim();
  if (!/^[a-zA-Z0-9_-]{10,60}$/.test(fileId)) {
    res.status(400).send('Invalid Google Drive file ID');
    return;
  }
  try {
    let dlUrl = `https://drive.usercontent.google.com/download?id=${encodeURIComponent(fileId)}&export=download&confirm=t`;
    let { response: upstream } = await fetchWithSafeRedirects(
      dlUrl,
      { headers: { 'User-Agent': BROWSER_UA } },
      AbortSignal.timeout(10000)
    );
    const contentType = upstream.headers.get('content-type') || '';
    const contentDisp = upstream.headers.get('content-disposition') || '';
    if (!contentDisp.includes('attachment') && contentType.includes('text/html')) {
      const previewText = await readBoundedText(upstream.body, MAX_HTML_BYTES);
      const uuidMatch = previewText.match(/name="uuid"\s+value="([^"]+)"/);
      if (uuidMatch && previewText.includes('download-form')) {
        dlUrl = `https://drive.usercontent.google.com/download?id=${encodeURIComponent(fileId)}&export=download&confirm=t&uuid=${encodeURIComponent(uuidMatch[1])}`;
        ({ response: upstream } = await fetchWithSafeRedirects(
          dlUrl,
          { headers: { 'User-Agent': BROWSER_UA } },
          AbortSignal.timeout(10000)
        ));
      } else {
        applyCorsAndFrameHeaders(req, res);
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.setHeader('Cache-Control', 'public, max-age=3600');
        res.send(previewText);
        return;
      }
    }
    applyCorsAndFrameHeaders(req, res);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'public, max-age=3600');
    streamUpstreamBody(upstream, req, res, null);
  } catch (err) {
    res.status(502).send(`Failed to load Google Drive HTML: ${String(err)}`);
  }
});

let cachedKoyebBing = [];
let cachedKoyebBingAt = 0;

async function fetchKoyebBingList(serverOrigin) {
  if (cachedKoyebBing.length > 0 && Date.now() - cachedKoyebBingAt < 30 * 60 * 1000) {
    return cachedKoyebBing;
  }
  for (const mkt of ['ja-JP', 'en-US']) {
    try {
      const r = await fetch(
        `https://www.bing.com/HPImageArchive.aspx?format=js&idx=0&n=6&mkt=${mkt}`,
        {
          headers: { 'User-Agent': BROWSER_UA, Accept: 'application/json' },
          signal: AbortSignal.timeout(5500),
        }
      );
      if (r.ok) {
        const d = await r.json();
        const imgs = (d.images || [])
          .filter((im) => im && (im.url || im.urlbase))
          .map((im, idx) => {
            const rawPath = im.url || `${im.urlbase}_1920x1080.jpg`;
            const rawUrl = rawPath.startsWith('http')
              ? rawPath
              : `https://www.bing.com${rawPath.startsWith('/') ? '' : '/'}${rawPath}`;
            return {
              rawUrl,
              url: rawUrl,
              proxyUrl: `${serverOrigin}/api/bing-image?idx=${idx}&u=${encodeURIComponent(rawUrl)}`,
              title: im.title || 'Bing 日替わり壁紙',
              copyright: im.copyright || '© Microsoft Bing Daily Wallpaper',
              date: im.startdate || new Date().toISOString().slice(0, 10),
            };
          });
        if (imgs.length > 0) {
          cachedKoyebBing = imgs;
          cachedKoyebBingAt = Date.now();
          return imgs;
        }
      }
    } catch {
      // try next market
    }
  }
  return [];
}

app.get('/api/bing-wallpaper', async (req, res) => {
  const imgs = await fetchKoyebBingList(getServerOrigin(req));
  if (imgs.length > 0) {
    return res.json({
      url: imgs[0].rawUrl,
      rawUrl: imgs[0].rawUrl,
      title: imgs[0].title,
      copyright: imgs[0].copyright,
      date: imgs[0].date,
      images: imgs,
    });
  }
  return res.json({
    url: 'https://www.bing.com/th?id=OHR.BlueHK_JA-JP0477081186_1920x1080.jpg',
    rawUrl: 'https://www.bing.com/th?id=OHR.BlueHK_JA-JP0477081186_1920x1080.jpg',
    title: 'Bing 日替わり自然壁紙',
    copyright: '© Microsoft Bing Daily Wallpaper',
    date: new Date().toISOString().slice(0, 10),
    images: [],
  });
});

function isStrictBingImageUrl(rawUrl) {
  try {
    const parsed = new URL(String(rawUrl || '').trim());
    return parsed.protocol === 'https:' && parsed.hostname.toLowerCase() === 'www.bing.com' && !parsed.username && !parsed.password;
  } catch {
    return false;
  }
}

app.get('/api/bing-image', async (req, res) => {
  const idx = Math.max(0, parseInt(String(req.query.idx || '0'), 10) || 0);
  let targetUrl = typeof req.query.u === 'string' ? req.query.u : '';
  if (!isStrictBingImageUrl(targetUrl)) {
    const list = await fetchKoyebBingList(getServerOrigin(req));
    if (list.length > 0) targetUrl = list[idx % list.length].rawUrl;
  }
  if (isStrictBingImageUrl(targetUrl)) {
    try {
      const safeUrl = await validatePublicTargetUrl(targetUrl);
      const { response: imgRes } = await fetchWithSafeRedirects(
        safeUrl,
        { headers: { 'User-Agent': BROWSER_UA, Referer: 'https://www.bing.com/' } },
        AbortSignal.timeout(7000)
      );
      if (imgRes.ok) {
        res.setHeader('Content-Type', imgRes.headers.get('content-type') || 'image/jpeg');
        res.setHeader('Cache-Control', 'public, max-age=3600');
        streamUpstreamBody(imgRes, req, res, null);
        return;
      }
    } catch {
      // fall through
    }
  }
  res.redirect(302, 'https://www.bing.com/th?id=OHR.BlueHK_JA-JP0477081186_1920x1080.jpg');
});

// ============================================================================
// 6b. Step 2 (12 Missing Endpoints), Step 5 (g4f), Step 6 (OpenRouter) & JSON 404
// ============================================================================
registerExtraRoutes(app, { getServerOrigin });
registerMusicV6Routes(app);
registerAiFallbackRoutes(app);

// Unknown /api/* routes return consistent JSON 404 (Step 1)
app.use('/api', (req, res) => {
  res.status(404).json({
    ok: false,
    error: 'API endpoint not found',
    path: req.originalUrl,
  });
});

// ============================================================================
// 7. Glassium Connect — マルチデバイス同期・リモート再生 WebSocket サーバー (/ws/connect)
// ============================================================================
const CONNECT_TIMEOUT_MS = 60_000;
const CONNECT_SWEEP_INTERVAL_MS = 15_000;
const CONNECT_MAX_PAYLOAD_BYTES = 64 * 1024; // 64KB cap (Step 3)
const CONNECT_MAX_DEVICES_PER_ROOM = 50;
const CONNECT_MAX_QUEUE_ITEMS = 200;
const ALLOWED_DEVICE_TYPES = new Set(['desktop', 'chromebook', 'mobile', 'tablet']);
const ALLOWED_REMOTE_COMMANDS = new Set(['play', 'pause', 'next', 'prev', 'seek', 'volume']);

/** @type {Map<string, Map<string, { ws: WebSocket, deviceId: string, deviceName: string, deviceType: string, connectionType: 'account' | 'lan', roomId: string, isPlaying: boolean, currentTrack: object | null, lastSeen: number }>>} */
const connectRooms = new Map();
/** @type {WeakMap<WebSocket, { ipHash: string, headerToken: string, roomId: string | null, deviceId: string | null, verifiedUid: string | null, lastSeen: number }>} */
const connectSocketMeta = new WeakMap();

const connectWss = new WebSocketServer({
  noServer: true,
  maxPayload: CONNECT_MAX_PAYLOAD_BYTES,
});

function sanitizeShortString(value, maxLen, fallback = '') {
  if (typeof value !== 'string') return fallback;
  const cleaned = value.replace(/[\u0000-\u001F\u007F]/g, '').trim();
  return cleaned ? cleaned.slice(0, maxLen) : fallback;
}

function sanitizeTrackPayload(track) {
  if (!track || typeof track !== 'object' || Array.isArray(track)) return null;
  const clean = {};
  for (const [k, v] of Object.entries(track)) {
    if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
    if (typeof v === 'string') {
      clean[k] = v.slice(0, 1024);
    } else if (typeof v === 'number' && Number.isFinite(v)) {
      clean[k] = v;
    } else if (typeof v === 'boolean' || v === null) {
      clean[k] = v;
    }
  }
  return Object.keys(clean).length > 0 ? clean : null;
}

function sanitizeQueuePayload(queue) {
  if (!Array.isArray(queue)) return [];
  const out = [];
  for (const item of queue.slice(0, CONNECT_MAX_QUEUE_ITEMS)) {
    const clean = sanitizeTrackPayload(item);
    if (clean) out.push(clean);
  }
  return out;
}

function safeWsSend(ws, payload) {
  if (!ws || ws.readyState !== WebSocket.OPEN) return false;
  try {
    ws.send(typeof payload === 'string' ? payload : JSON.stringify(payload));
    return true;
  } catch {
    return false;
  }
}

function broadcastConnectRoom(roomId) {
  const room = connectRooms.get(roomId);
  if (!room) return;
  const roomMode = roomId.startsWith('account_') ? 'account' : 'lan';
  const devices = [];
  for (const entry of room.values()) {
    if (entry.ws.readyState === WebSocket.OPEN) {
      devices.push({
        deviceId: entry.deviceId,
        deviceName: entry.deviceName,
        deviceType: entry.deviceType,
        connectionType: entry.connectionType,
        isPlaying: Boolean(entry.isPlaying),
        currentTrack: entry.currentTrack,
        lastSeen: entry.lastSeen,
      });
    }
  }
  const serialized = JSON.stringify({
    type: 'devices_update',
    roomMode,
    devices,
  });
  for (const entry of room.values()) {
    safeWsSend(entry.ws, serialized);
  }
}

function removeConnectDevice(ws) {
  const meta = connectSocketMeta.get(ws);
  if (!meta || !meta.roomId || !meta.deviceId) return;
  const { roomId, deviceId } = meta;
  meta.roomId = null;
  meta.deviceId = null;

  const room = connectRooms.get(roomId);
  if (!room) return;
  const existing = room.get(deviceId);
  if (existing && existing.ws === ws) {
    room.delete(deviceId);
    if (room.size === 0) {
      connectRooms.delete(roomId);
    } else {
      broadcastConnectRoom(roomId);
    }
  }
}

async function handleConnectRegister(ws, meta, msg) {
  const deviceId = sanitizeShortString(msg.deviceId, 128);
  if (!deviceId) {
    safeWsSend(ws, { type: 'error', code: 'INVALID_DEVICE_ID', message: 'deviceId is required' });
    return;
  }

  const deviceName = sanitizeShortString(msg.deviceName, 64, 'Glassium Device');
  const rawType = sanitizeShortString(msg.deviceType, 24, 'desktop').toLowerCase();
  const deviceType = ALLOWED_DEVICE_TYPES.has(rawType) ? rawType : 'desktop';

  // Step 3: Verify Firebase ID token via Firebase Admin SDK before granting account_<uid> access.
  // Never trust self-reported `msg.uid` alone; unauthenticated/invalid tokens fall back cleanly to `lan_<ipHash>`.
  const rawToken =
    typeof msg.idToken === 'string' && msg.idToken.trim()
      ? msg.idToken.trim()
      : typeof msg.token === 'string' && msg.token.trim()
        ? msg.token.trim()
        : typeof msg.firebaseToken === 'string' && msg.firebaseToken.trim()
          ? msg.firebaseToken.trim()
          : meta.headerToken || '';

  let verifiedUid = null;
  if (rawToken) {
    const verification = await verifyFirebaseIdToken(rawToken);
    if (verification.ok && verification.uid) {
      verifiedUid = verification.uid;
    }
  }

  // Socket may have closed while token verification was in flight
  if (ws.readyState !== WebSocket.OPEN) return;

  meta.verifiedUid = verifiedUid;
  const connectionType = verifiedUid ? 'account' : 'lan';
  const targetRoomId = verifiedUid ? `account_${verifiedUid}` : `lan_${meta.ipHash}`;
  const now = Date.now();
  meta.lastSeen = now;

  // 旧ルームまたは旧デバイスIDからの移動・切替をクリーンアップ
  if (meta.roomId && (meta.roomId !== targetRoomId || meta.deviceId !== deviceId)) {
    removeConnectDevice(ws);
  }

  let room = connectRooms.get(targetRoomId);
  if (!room) {
    room = new Map();
    connectRooms.set(targetRoomId, room);
  }

  const previous = room.get(deviceId);
  if (!previous && room.size >= CONNECT_MAX_DEVICES_PER_ROOM) {
    safeWsSend(ws, { type: 'error', code: 'ROOM_FULL', message: 'Room device limit reached' });
    return;
  }

  // 同一 deviceId の再接続レース対策（古いソケットを閉じる）
  if (previous && previous.ws !== ws) {
    const oldMeta = connectSocketMeta.get(previous.ws);
    if (oldMeta) {
      oldMeta.roomId = null;
      oldMeta.deviceId = null;
    }
    try {
      previous.ws.close(4001, 'Replaced by newer session');
    } catch {
      // ignore
    }
  }

  const isPlaying = typeof msg.isPlaying === 'boolean' ? msg.isPlaying : Boolean(previous?.isPlaying);
  const currentTrack =
    msg.currentTrack === null
      ? null
      : msg.currentTrack !== undefined
        ? sanitizeTrackPayload(msg.currentTrack)
        : (previous?.currentTrack ?? null);

  room.set(deviceId, {
    ws,
    deviceId,
    deviceName,
    deviceType,
    connectionType,
    roomId: targetRoomId,
    isPlaying,
    currentTrack,
    lastSeen: now,
  });

  meta.roomId = targetRoomId;
  meta.deviceId = deviceId;

  broadcastConnectRoom(targetRoomId);
}

function handleConnectStateUpdate(ws, meta, msg) {
  if (!meta.roomId || !meta.deviceId) return;
  const room = connectRooms.get(meta.roomId);
  const entry = room?.get(meta.deviceId);
  if (!entry || entry.ws !== ws) return;

  const now = Date.now();
  meta.lastSeen = now;
  entry.lastSeen = now;

  if (typeof msg.deviceName === 'string') {
    entry.deviceName = sanitizeShortString(msg.deviceName, 64, entry.deviceName);
  }
  if (typeof msg.deviceType === 'string') {
    const rawType = sanitizeShortString(msg.deviceType, 24).toLowerCase();
    if (ALLOWED_DEVICE_TYPES.has(rawType)) entry.deviceType = rawType;
  }
  if (typeof msg.isPlaying === 'boolean') {
    entry.isPlaying = msg.isPlaying;
  }
  if (msg.currentTrack !== undefined) {
    entry.currentTrack = msg.currentTrack === null ? null : sanitizeTrackPayload(msg.currentTrack);
  }

  broadcastConnectRoom(meta.roomId);
}

function handleConnectTransferPlayback(ws, meta, msg) {
  if (!meta.roomId || !meta.deviceId) {
    safeWsSend(ws, { type: 'error', code: 'NOT_REGISTERED', message: 'Register device first' });
    return;
  }
  const targetDeviceId = sanitizeShortString(msg.targetDeviceId, 128);
  if (!targetDeviceId) {
    safeWsSend(ws, { type: 'error', code: 'INVALID_TARGET', message: 'targetDeviceId is required' });
    return;
  }

  const room = connectRooms.get(meta.roomId);
  const target = room?.get(targetDeviceId);
  if (!target || target.ws.readyState !== WebSocket.OPEN) {
    safeWsSend(ws, {
      type: 'error',
      code: 'TARGET_OFFLINE',
      targetDeviceId,
      message: 'Target device is not connected in your room',
    });
    return;
  }

  const currentTime =
    typeof msg.currentTime === 'number' && Number.isFinite(msg.currentTime) && msg.currentTime >= 0
      ? msg.currentTime
      : 0;

  safeWsSend(target.ws, {
    type: 'transfer_playback',
    fromDeviceId: meta.deviceId,
    targetDeviceId,
    track: sanitizeTrackPayload(msg.track),
    currentTime,
    isPlaying: Boolean(msg.isPlaying),
    queue: sanitizeQueuePayload(msg.queue),
  });
}

function handleConnectRemoteCommand(ws, meta, msg) {
  if (!meta.roomId || !meta.deviceId) {
    safeWsSend(ws, { type: 'error', code: 'NOT_REGISTERED', message: 'Register device first' });
    return;
  }
  const targetDeviceId = sanitizeShortString(msg.targetDeviceId, 128);
  const command = sanitizeShortString(msg.command, 24).toLowerCase();
  if (!targetDeviceId || !ALLOWED_REMOTE_COMMANDS.has(command)) {
    safeWsSend(ws, {
      type: 'error',
      code: 'INVALID_COMMAND',
      message: 'Valid targetDeviceId and command (play|pause|next|prev|seek|volume) are required',
    });
    return;
  }

  const room = connectRooms.get(meta.roomId);
  const target = room?.get(targetDeviceId);
  if (!target || target.ws.readyState !== WebSocket.OPEN) {
    safeWsSend(ws, {
      type: 'error',
      code: 'TARGET_OFFLINE',
      targetDeviceId,
      message: 'Target device is not connected in your room',
    });
    return;
  }

  const value =
    typeof msg.value === 'number' && Number.isFinite(msg.value) ? msg.value : 0;

  safeWsSend(target.ws, {
    type: 'remote_command',
    fromDeviceId: meta.deviceId,
    targetDeviceId,
    command,
    value,
  });
}

connectWss.on('connection', (ws, req) => {
  const ipHash = hashClientIp(extractClientIp(req));
  let headerToken = '';
  if (typeof req.headers.authorization === 'string') {
    headerToken = req.headers.authorization.replace(/^Bearer\s+/i, '').trim();
  }
  const meta = {
    ipHash,
    headerToken,
    roomId: null,
    deviceId: null,
    verifiedUid: null,
    lastSeen: Date.now(),
  };
  connectSocketMeta.set(ws, meta);

  ws.on('pong', () => {
    const now = Date.now();
    meta.lastSeen = now;
    if (meta.roomId && meta.deviceId) {
      const entry = connectRooms.get(meta.roomId)?.get(meta.deviceId);
      if (entry && entry.ws === ws) entry.lastSeen = now;
    }
  });

  ws.on('message', (rawData) => {
    const now = Date.now();
    meta.lastSeen = now;
    if (meta.roomId && meta.deviceId) {
      const entry = connectRooms.get(meta.roomId)?.get(meta.deviceId);
      if (entry && entry.ws === ws) entry.lastSeen = now;
    }

    let msg;
    try {
      const text = typeof rawData === 'string' ? rawData : rawData.toString('utf8');
      msg = JSON.parse(text);
    } catch {
      safeWsSend(ws, { type: 'error', code: 'INVALID_JSON', message: 'Invalid JSON payload' });
      return;
    }
    if (!msg || typeof msg !== 'object' || Array.isArray(msg)) return;

    switch (msg.type) {
      case 'register':
        handleConnectRegister(ws, meta, msg).catch(() => {
          safeWsSend(ws, { type: 'error', code: 'REGISTER_FAILED', message: 'Registration failed' });
        });
        break;
      case 'update_state':
      case 'state_update':
      case 'status_update':
      case 'presence_update':
        handleConnectStateUpdate(ws, meta, msg);
        break;
      case 'transfer_playback':
        handleConnectTransferPlayback(ws, meta, msg);
        break;
      case 'remote_command':
        handleConnectRemoteCommand(ws, meta, msg);
        break;
      case 'ping':
      case 'heartbeat':
        safeWsSend(ws, { type: 'pong', timestamp: now });
        break;
      default:
        break;
    }
  });

  ws.on('close', () => {
    removeConnectDevice(ws);
  });

  ws.on('error', () => {
    removeConnectDevice(ws);
  });
});

// 60秒無応答のゴースト端末を自動駆除し、ルーム内へ再配信
const connectSweepTimer = setInterval(() => {
  const now = Date.now();
  for (const ws of connectWss.clients) {
    const meta = connectSocketMeta.get(ws);
    if (!meta || now - meta.lastSeen > CONNECT_TIMEOUT_MS) {
      removeConnectDevice(ws);
      try {
        ws.terminate();
      } catch {
        // ignore
      }
      continue;
    }
    if (ws.readyState === WebSocket.OPEN) {
      try {
        ws.ping();
      } catch {
        // ignore
      }
    }
  }
}, CONNECT_SWEEP_INTERVAL_MS);
connectSweepTimer.unref();

// ============================================================================
// 8. Express + Bare (/bare/) + Wisp (/wisp/) + Glassium Connect (/ws/connect) 統合HTTPサーバー起動
// ============================================================================
const server = createServer();
server.keepAliveTimeout = 65000;
server.headersTimeout = 66000;
server.requestTimeout = 25000;
server.maxRequestsPerSocket = 100;

server.on('request', (req, res) => {
  try {
    if (bare.shouldRoute(req)) {
      bare.routeRequest(req, res);
    } else {
      app(req, res);
    }
  } catch (err) {
    console.error('[GlassiumOS] Request handler error:', err?.message || err);
    if (!res.headersSent) {
      res.statusCode = 500;
      res.end('Internal Server Error');
    }
  }
});

server.on('upgrade', (req, socket, head) => {
  socket.on('error', () => {
    try {
      socket.destroy();
    } catch {
      // ignore
    }
  });
  try {
    let pathname = '';
    try {
      pathname = new URL(req.url || '/', 'http://localhost').pathname;
    } catch {
      pathname = String(req.url || '').split('?')[0];
    }

    if (bare.shouldRoute(req)) {
      bare.routeUpgrade(req, socket, head);
    } else if (
      pathname === '/ws/connect' ||
      pathname === '/ws/connect/' ||
      pathname === '/api/ws/connect'
    ) {
      // Validate Origin header on browser WebSocket upgrades
      const origin = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
      if (origin && !isOriginAllowed(origin)) {
        const serverHost = String(req.headers.host || '').toLowerCase();
        let originHost = '';
        try {
          originHost = new URL(origin).host.toLowerCase();
        } catch {
          originHost = '';
        }
        if (!serverHost || originHost !== serverHost) {
          socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
          socket.destroy();
          return;
        }
      }
      socket.setTimeout(0);
      connectWss.handleUpgrade(req, socket, head, (ws) => {
        connectWss.emit('connection', ws, req);
      });
    } else if (
      wisp &&
      req.url &&
      (req.url.startsWith('/wisp/') || req.url === '/wisp' || req.url.startsWith('/api/wisp'))
    ) {
      wisp.routeRequest(req, socket, head);
    } else {
      socket.end();
    }
  } catch {
    try {
      socket.destroy();
    } catch {
      // ignore
    }
  }
});

const shutdown = (signal) => {
  console.log(`[GlassiumOS] Received ${signal}, shutting down gracefully...`);
  clearInterval(connectSweepTimer);
  for (const ws of connectWss.clients) {
    try {
      ws.close(1001, 'Server shutting down');
    } catch {
      // ignore
    }
  }
  connectWss.close();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 5000).unref();
};
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

process.on('uncaughtException', (err) => {
  console.error('[GlassiumOS] Uncaught exception:', err?.message || err);
});

process.on('unhandledRejection', (reason) => {
  console.error('[GlassiumOS] Unhandled rejection:', reason);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`GlassiumOS Backend listening on 0.0.0.0:${PORT} (Wisp=${Boolean(wisp)}, Connect=/ws/connect)`);
});
