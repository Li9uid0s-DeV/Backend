import { createServer } from 'node:http';
import dns from 'node:dns/promises';
import net from 'node:net';
import { Readable } from 'node:stream';
import type { ReadableStream as WebReadableStream } from 'node:stream/web';
import express, { type Request, type Response, type NextFunction } from 'express';

const PORT = Number.parseInt(process.env.PORT || '3000', 10) || 3000;
const MAX_HTML_BYTES = 2 * 1024 * 1024; // 2MB hard cap to keep 512MB container OOM-proof
const UPSTREAM_TIMEOUT_MS = 15_000;
const MAX_REDIRECTS = 5;

const BROWSER_UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

const BLOCKED_RESPONSE_HEADERS = new Set([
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

const app = express();
app.disable('x-powered-by');
app.set('etag', false);
app.set('trust proxy', 1);

function applyCorsAndFrameHeaders(res: Response): void {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD');
  res.setHeader(
    'Access-Control-Allow-Headers',
    'Content-Type, Authorization, Range, X-Requested-With, Accept, Origin'
  );
  res.setHeader(
    'Access-Control-Expose-Headers',
    'Content-Length, Content-Range, Accept-Ranges, Content-Type, X-Final-Url'
  );
  res.setHeader('Access-Control-Max-Age', '86400');
  res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
  res.removeHeader('X-Frame-Options');
  res.removeHeader('Content-Security-Policy');
  res.removeHeader('Content-Security-Policy-Report-Only');
}

app.use((req: Request, res: Response, next: NextFunction) => {
  applyCorsAndFrameHeaders(res);
  if (req.method === 'OPTIONS') {
    res.sendStatus(204);
    return;
  }
  next();
});

function getServerOrigin(req: Request): string {
  const protoHeader = req.headers['x-forwarded-proto'];
  const proto = (Array.isArray(protoHeader) ? protoHeader[0] : protoHeader || req.protocol || 'https')
    .split(',')[0]
    .trim();
  const host = req.headers.host || `localhost:${PORT}`;
  return `${proto}://${host}`;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function isPrivateOrBlockedIPv4(ip: string): boolean {
  const parts = ip.split('.').map((n) => Number.parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
  if (a === 127) return true; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 192 && b === 0 && (parts[2] === 0 || parts[2] === 2)) return true;
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmarking
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function isPrivateOrBlockedIP(ip: string): boolean {
  const normalized = ip.trim().toLowerCase();
  const version = net.isIP(normalized);
  if (version === 4) {
    return isPrivateOrBlockedIPv4(normalized);
  }
  if (version === 6) {
    if (normalized === '::' || normalized === '::1') return true;
    if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true; // ULA fc00::/7
    if (
      normalized.startsWith('fe8') ||
      normalized.startsWith('fe9') ||
      normalized.startsWith('fea') ||
      normalized.startsWith('feb')
    ) {
      return true; // fe80::/10 link-local
    }
    if (normalized.startsWith('ff')) return true; // multicast
    if (normalized.startsWith('::ffff:')) {
      const mapped = normalized.slice(7);
      if (net.isIPv4(mapped)) {
        return isPrivateOrBlockedIPv4(mapped);
      }
      return true;
    }
    return false;
  }
  return true;
}

async function validatePublicTargetUrl(rawInput: string): Promise<URL> {
  const trimmed = rawInput.trim();
  if (!trimmed || trimmed.length > 4096) {
    throw new Error('Invalid URL length');
  }
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  const parsed = new URL(withScheme);

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http and https URLs are allowed');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Credentials in URL are not allowed');
  }

  const hostname = parsed.hostname.toLowerCase();
  if (
    !hostname ||
    hostname === 'localhost' ||
    hostname.endsWith('.localhost') ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname === 'metadata.google.internal'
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
  if (!records || records.length === 0) {
    throw new Error('DNS resolution returned no addresses');
  }
  for (const record of records) {
    if (isPrivateOrBlockedIP(record.address)) {
      throw new Error('Resolved IP address is private or blocked');
    }
  }
  return parsed;
}

async function fetchWithSafeRedirects(
  initialUrl: URL,
  method: string,
  headers: Record<string, string>,
  signal: AbortSignal
): Promise<{ response: globalThis.Response; finalUrl: URL }> {
  let currentUrl = initialUrl;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const response = await fetch(currentUrl.toString(), {
      method,
      headers,
      redirect: 'manual',
      signal,
    });

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      await response.body?.cancel().catch(() => {});
      if (!location) {
        return { response, finalUrl: currentUrl };
      }
      if (hop === MAX_REDIRECTS) {
        throw new Error('Too many redirects');
      }
      const nextRaw = new URL(location, currentUrl).toString();
      currentUrl = await validatePublicTargetUrl(nextRaw);
      continue;
    }

    return { response, finalUrl: currentUrl };
  }

  throw new Error('Redirect limit exceeded');
}

function stripHtmlFrameBlockers(html: string): string {
  return html
    .replace(/<meta[^>]*http-equiv\s*=\s*["']?\s*Content-Security-Policy(?:-Report-Only)?\s*["']?[^>]*>/gi, '')
    .replace(/<meta[^>]*http-equiv\s*=\s*["']?\s*X-Frame-Options\s*["']?[^>]*>/gi, '')
    .replace(/\sintegrity\s*=\s*["'][^"']*["']/gi, '')
    .replace(/\scrossorigin(?:\s*=\s*["'][^"']*["'])?/gi, '');
}

function buildIframeHelper(proxyOrigin: string, finalUrl: URL, routePrefix: string): string {
  const safeBase = escapeHtml(finalUrl.href);
  const proxyBaseJson = JSON.stringify(`${proxyOrigin}${routePrefix}?url=`).replace(/</g, '\\u003c');
  const finalHrefJson = JSON.stringify(finalUrl.href).replace(/</g, '\\u003c');

  return `<base href="${safeBase}"><meta name="referrer" content="no-referrer"><script>(function(){
var PROXY_BASE=${proxyBaseJson};
var BASE_HREF=${finalHrefJson};
function notifyAndGo(abs){
  try{
    window.parent.postMessage({type:'GLASSIUM_PROXY_NAV',url:abs},'*');
    window.parent.postMessage({type:'LIQUID_BROWSER_NAV',url:abs},'*');
  }catch(e){}
  window.location.href=PROXY_BASE+encodeURIComponent(abs);
}
document.addEventListener('click',function(e){
  var t=e.target;
  var a=t&&t.closest?t.closest('a'):null;
  if(!a)return;
  var href=a.getAttribute('href');
  if(!href||href.charAt(0)==='#'||/^javascript:/i.test(href)||/^mailto:/i.test(href)||/^tel:/i.test(href))return;
  e.preventDefault();
  try{notifyAndGo(new URL(href,BASE_HREF).href);}catch(err){}
},true);
document.addEventListener('submit',function(e){
  var form=e.target;
  if(!form||form.tagName!=='FORM')return;
  var method=(form.getAttribute('method')||'GET').toUpperCase();
  if(method!=='GET')return;
  e.preventDefault();
  try{
    var action=form.getAttribute('action')||BASE_HREF;
    var u=new URL(action,BASE_HREF);
    var fd=new FormData(form);
    fd.forEach(function(v,k){u.searchParams.set(k,String(v));});
    notifyAndGo(u.href);
  }catch(err){}
},true);
})();</script>`;
}

async function readBoundedText(
  body: WebReadableStream<Uint8Array>,
  maxBytes: number
): Promise<{ text: string; truncated: boolean }> {
  const reader = body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  let truncated = false;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      if (total + value.byteLength > maxBytes) {
        const remaining = maxBytes - total;
        if (remaining > 0) {
          chunks.push(Buffer.from(value.subarray(0, remaining)));
        }
        truncated = true;
        await reader.cancel().catch(() => {});
        break;
      }

      chunks.push(Buffer.from(value));
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }

  return { text: Buffer.concat(chunks).toString('utf8'), truncated };
}

function streamUpstreamBody(
  upstream: globalThis.Response,
  req: Request,
  res: Response,
  controller: AbortController
): void {
  if (!upstream.body) {
    res.end();
    return;
  }

  const nodeStream = Readable.fromWeb(upstream.body as unknown as WebReadableStream);
  const cleanup = () => {
    controller.abort();
    if (!nodeStream.destroyed) {
      nodeStream.destroy();
    }
  };

  req.on('close', cleanup);
  res.on('close', cleanup);

  nodeStream.on('error', () => {
    if (!res.headersSent) {
      res.status(502).end();
    } else if (!res.destroyed) {
      res.destroy();
    }
  });

  nodeStream.pipe(res);
}

// Health check & Render sleep wake-up endpoint
app.get(['/health', '/api/health', '/healthz'], (_req: Request, res: Response) => {
  const mem = process.memoryUsage();
  res.status(200).json({
    status: 'ok',
    ok: true,
    service: 'GlassiumOS Backend',
    uptimeSeconds: Math.floor(process.uptime()),
    memoryMB: {
      rss: Math.round((mem.rss / 1024 / 1024) * 10) / 10,
      heapUsed: Math.round((mem.heapUsed / 1024 / 1024) * 10) / 10,
      heapTotal: Math.round((mem.heapTotal / 1024 / 1024) * 10) / 10,
    },
    timestamp: Date.now(),
  });
});

// Lightweight iframe-compatible reverse proxy
async function handleProxy(req: Request, res: Response): Promise<void> {
  const rawUrl = typeof req.query.url === 'string' ? req.query.url.trim() : '';
  const isRaw = req.query.raw === '1' || req.query.raw === 'true';

  if (!rawUrl) {
    res.status(400).json({ error: 'Missing url query parameter' });
    return;
  }

  let targetUrl: URL;
  try {
    targetUrl = await validatePublicTargetUrl(rawUrl);
  } catch (err) {
    res.status(400).json({
      error: err instanceof Error ? err.message : 'Invalid or blocked target URL',
    });
    return;
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), UPSTREAM_TIMEOUT_MS);
  const abortOnClose = () => controller.abort();
  req.on('close', abortOnClose);

  try {
    const forwardHeaders: Record<string, string> = {
      'User-Agent': BROWSER_UA,
      Accept:
        typeof req.headers.accept === 'string'
          ? req.headers.accept
          : 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
      'Accept-Language': 'ja,en-US;q=0.9,en;q=0.8',
      'Accept-Encoding': 'identity',
      Referer: `${targetUrl.protocol}//${targetUrl.host}/`,
    };
    if (typeof req.headers.range === 'string') {
      forwardHeaders.Range = req.headers.range;
    }

    const method = req.method === 'HEAD' ? 'HEAD' : 'GET';
    const { response: upstream, finalUrl } = await fetchWithSafeRedirects(
      targetUrl,
      method,
      forwardHeaders,
      controller.signal
    );

    clearTimeout(timeoutId);
    req.off('close', abortOnClose);

    applyCorsAndFrameHeaders(res);
    res.setHeader('X-Final-Url', finalUrl.href);

    const hasContentEncoding = upstream.headers.has('content-encoding');
    upstream.headers.forEach((value, key) => {
      const lowerKey = key.toLowerCase();
      if (BLOCKED_RESPONSE_HEADERS.has(lowerKey)) return;
      if (hasContentEncoding && lowerKey === 'content-length') return;
      res.setHeader(key, value);
    });

    const contentType = upstream.headers.get('content-type') || 'application/octet-stream';
    const contentLengthHeader = upstream.headers.get('content-length');
    const contentLength = contentLengthHeader ? Number.parseInt(contentLengthHeader, 10) : 0;
    const isHtml =
      contentType.toLowerCase().includes('text/html') ||
      contentType.toLowerCase().includes('application/xhtml+xml');

    if (
      method !== 'HEAD' &&
      !isRaw &&
      isHtml &&
      upstream.body &&
      (!contentLength || contentLength <= MAX_HTML_BYTES)
    ) {
      res.removeHeader('content-length');
      const { text } = await readBoundedText(
        upstream.body as unknown as WebReadableStream<Uint8Array>,
        MAX_HTML_BYTES
      );
      let html = stripHtmlFrameBlockers(text);

      const routePrefix = req.path.startsWith('/api/proxy') ? '/api/proxy' : '/proxy';
      const helper = buildIframeHelper(getServerOrigin(req), finalUrl, routePrefix);

      if (/<head[^>]*>/i.test(html)) {
        html = html.replace(/<head[^>]*>/i, (match) => `${match}\n${helper}`);
      } else {
        html = `<!DOCTYPE html><html><head><meta charset="utf-8">${helper}</head><body>${html}</body></html>`;
      }

      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      res.status(upstream.status).send(html);
      return;
    }

    if (finalUrl.pathname.toLowerCase().endsWith('.wasm') || contentType.includes('wasm')) {
      res.setHeader('Content-Type', 'application/wasm');
    }

    res.status(upstream.status);
    if (method === 'HEAD') {
      await upstream.body?.cancel().catch(() => {});
      res.end();
      return;
    }

    streamUpstreamBody(upstream, req, res, controller);
  } catch (err) {
    clearTimeout(timeoutId);
    req.off('close', abortOnClose);
    if (!res.headersSent) {
      const isTimeout = err instanceof Error && err.name === 'AbortError';
      res.status(isTimeout ? 504 : 502).json({
        error: isTimeout
          ? 'Upstream request timed out'
          : `Proxy error: ${err instanceof Error ? err.message : 'Unknown error'}`,
      });
    } else if (!res.destroyed) {
      res.destroy();
    }
  }
}

app.get(['/proxy', '/api/proxy'], handleProxy);
app.head(['/proxy', '/api/proxy'], handleProxy);

function start(): void {
  app.get('/', (_req: Request, res: Response) => {
    res.status(200).json({
      status: 'ok',
      service: 'GlassiumOS Backend',
      endpoints: {
        health: '/health',
        proxy: '/proxy?url=https://example.com',
      },
      timestamp: Date.now(),
    });
  });

  const server = createServer(app);
  server.keepAliveTimeout = 65_000;
  server.headersTimeout = 66_000;
  server.requestTimeout = 25_000;
  server.maxRequestsPerSocket = 100;

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`[GlassiumOS Backend] Listening on 0.0.0.0:${PORT} (env=${process.env.NODE_ENV || 'development'})`);
  });

  const shutdown = (signal: string) => {
    console.log(`[GlassiumOS Backend] Received ${signal}, closing gracefully...`);
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(0), 5000).unref();
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

process.on('uncaughtException', (err) => {
  console.error('[GlassiumOS Backend] Uncaught exception:', err.message);
});

process.on('unhandledRejection', (reason) => {
  console.error('[GlassiumOS Backend] Unhandled rejection:', reason);
});

start();
