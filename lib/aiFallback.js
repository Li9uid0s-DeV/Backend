/**
 * Step 5 (Optional Free AI g4f Route), OpenRouter Relay & Kilo/OVH Shared Fallback
 * ----------------------------------------------------------------------------
 * - GET /api/ai/g4f/health & POST /api/ai/g4f: Node-native lightweight provider chain.
 * - POST /api/ai/openrouter: Uses process.env.OPENROUTER_API_KEY and strictly blocks paid
 *   models (returns HTTP 400) unless OPENROUTER_ALLOW_PAID=true. Only openrouter/free or
 *   model IDs ending in :free are permitted on the shared key. Passes through 429 without retry.
 * - POST /api/ai/kilo-ovh: Fixed-destination, rate-limited final fallback via Kilo Gateway
 *   (kilo-auto/free) and OVHcloud AI Endpoints (gpt-oss-20b). Never relays arbitrary URLs.
 * - ZERO prompt or key logging across all routes.
 */

import {
  BROWSER_UA,
  extractClientIp,
  createRateAndConcurrencyLimiter,
  validatePublicTargetUrl,
} from './security.js';

const MAX_AI_PAYLOAD_BYTES = 64 * 1024; // 64KB cap on serialized messages
const MAX_MESSAGES = 30;
const G4F_MAX_TIMEOUT_MS = 7500;
const G4F_DEFAULT_TIMEOUT_MS = 7000;
const PROVIDER_COOLDOWN_MS = 60_000;

const G4F_PRIVACY_NOTICE =
  'g4f経路は外部の無料プロバイダを経由するため、規約上の制約や可用性の変動があります。個人情報・パスワード・機密情報は送信しないでください。';

/**
 * Default Node-native free OpenAI-compatible provider entries (public endpoints).
 * NOTE: Public free endpoints may change behavior, throttle shared Render egress IPs,
 * or become unavailable without notice. Replace or override via G4F_PROVIDERS env var.
 */
const DEFAULT_G4F_PROVIDERS = [
  {
    name: 'pollinations',
    url: 'https://text.pollinations.ai/openai',
    defaultModel: 'openai',
    isPublicInstance: true,
  },
  {
    name: 'llm7-free',
    url: 'https://api.llm7.io/v1/chat/completions',
    defaultModel: 'gpt-4o-mini',
    isPublicInstance: true,
  },
];

/** @type {Map<string, { failUntil: number, lastError: string }>} */
const g4fProviderCooldowns = new Map();

function isG4fEnabled() {
  const val = String(process.env.G4F_ENABLED || '').trim().toLowerCase();
  return val === 'true' || val === '1' || val === 'yes';
}

function getG4fTimeoutMs() {
  const parsed = Number.parseInt(String(process.env.G4F_TIMEOUT_MS || ''), 10);
  if (!Number.isFinite(parsed) || parsed < 1000) return G4F_DEFAULT_TIMEOUT_MS;
  return Math.min(parsed, G4F_MAX_TIMEOUT_MS);
}

function getG4fProviders() {
  const raw = String(process.env.G4F_PROVIDERS || '').trim();
  if (!raw) return DEFAULT_G4F_PROVIDERS;

  try {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      const valid = parsed
        .filter((p) => p && typeof p.url === 'string' && /^https?:\/\//i.test(p.url))
        .map((p, idx) => ({
          name: String(p.name || `custom-${idx + 1}`).slice(0, 40),
          url: p.url.trim(),
          defaultModel: String(p.defaultModel || p.model || 'openai').slice(0, 80),
          isPublicInstance: p.isPublicInstance !== false,
        }));
      if (valid.length > 0) return valid;
    }
  } catch {
    // Allow comma-separated URL or name=url syntax
    const list = raw
      .split(',')
      .map((entry) => entry.trim())
      .filter(Boolean)
      .map((entry, idx) => {
        const eqIdx = entry.indexOf('=');
        if (eqIdx > 0 && /^https?:\/\//i.test(entry.slice(eqIdx + 1))) {
          return {
            name: entry.slice(0, eqIdx).trim().slice(0, 40),
            url: entry.slice(eqIdx + 1).trim(),
            defaultModel: 'openai',
            isPublicInstance: true,
          };
        }
        if (/^https?:\/\//i.test(entry)) {
          return {
            name: `provider-${idx + 1}`,
            url: entry,
            defaultModel: 'openai',
            isPublicInstance: true,
          };
        }
        return null;
      })
      .filter(Boolean);
    if (list.length > 0) return list;
  }

  return DEFAULT_G4F_PROVIDERS;
}

function normalizeMessages(body) {
  if (!body || typeof body !== 'object') return null;

  const rawSize = Buffer.byteLength(JSON.stringify(body), 'utf8');
  if (rawSize > MAX_AI_PAYLOAD_BYTES) {
    return { error: 'Request payload exceeds 64KB limit', status: 413 };
  }

  const out = [];
  if (Array.isArray(body.messages) && body.messages.length > 0) {
    for (const m of body.messages.slice(-MAX_MESSAGES)) {
      if (!m || typeof m !== 'object') continue;
      const role = ['system', 'user', 'assistant'].includes(String(m.role)) ? String(m.role) : 'user';
      const content = typeof m.content === 'string' ? m.content.trim() : '';
      if (!content) continue;
      out.push({ role, content: content.slice(0, 8000) });
    }
  } else if (typeof body.prompt === 'string' && body.prompt.trim()) {
    out.push({ role: 'user', content: body.prompt.trim().slice(0, 8000) });
  }

  if (out.length === 0) {
    return { error: 'messages array (or prompt) is required', status: 400 };
  }

  return { messages: out };
}

function scrubSecret(text, secret) {
  const str = String(text || '');
  if (!secret || secret.length < 6) return str;
  return str.split(secret).join('[REDACTED]');
}

export function registerAiFallbackRoutes(app) {
  // Rate limiters tuned for Render shared egress IP & OpenRouter free quota
  const g4fLimiter = createRateAndConcurrencyLimiter({
    windowMs: 60_000,
    maxPerIp: 8,
    maxGlobal: 25,
    maxConcurrent: 4,
  });

  const openRouterLimiter = createRateAndConcurrencyLimiter({
    windowMs: 60_000,
    maxPerIp: 5,
    maxGlobal: 18, // OpenRouter free tier ~20 req/min shared across all users
    maxConcurrent: 4,
    dailyMaxGlobal: 950, // OpenRouter free tier ~1,000 req/day
  });

  const kiloOvhLimiter = createRateAndConcurrencyLimiter({
    windowMs: 60_000,
    maxPerIp: 4,
    maxGlobal: 16,
    maxConcurrent: 3,
    dailyMaxGlobal: 600,
  });

  // ==========================================================================
  // Step 5: GET /api/ai/g4f/health (Lightweight, does NOT burn provider quota)
  // ==========================================================================
  app.get('/api/ai/g4f/health', (_req, res) => {
    const enabled = isG4fEnabled();
    const providers = getG4fProviders();
    const now = Date.now();
    const providerStates = providers.map((p) => {
      const cd = g4fProviderCooldowns.get(p.name);
      const coolingDown = Boolean(cd && cd.failUntil > now);
      return {
        name: p.name,
        available: enabled && !coolingDown,
        isPublicInstance: p.isPublicInstance,
        ...(coolingDown ? { cooldownSec: Math.ceil((cd.failUntil - now) / 1000) } : {}),
      };
    });
    const activeProviders = providerStates.filter((p) => p.available).length;

    return res.json({
      ok: enabled && activeProviders > 0,
      enabled,
      configured: enabled,
      available: enabled && activeProviders > 0,
      provider: 'g4f',
      mode: 'node-native-lightweight',
      activeProviders,
      totalProviders: providers.length,
      providers: providerStates,
      timeoutMs: getG4fTimeoutMs(),
      rateLimit: g4fLimiter.getStats(),
      notice: G4F_PRIVACY_NOTICE,
      checkedAt: now,
    });
  });

  // ==========================================================================
  // Step 5: POST /api/ai/g4f (Node-native provider waterfall, <= 7s total)
  // ==========================================================================
  app.post('/api/ai/g4f', async (req, res) => {
    if (!isG4fEnabled()) {
      return res.status(503).json({
        ok: false,
        configured: false,
        provider: 'g4f',
        error: 'g4f route is disabled (set G4F_ENABLED=true to enable)',
      });
    }

    const parsed = normalizeMessages(req.body);
    if (!parsed || parsed.error) {
      return res.status(parsed?.status || 400).json({
        ok: false,
        configured: true,
        provider: 'g4f',
        error: parsed?.error || 'Invalid request',
      });
    }

    const clientIp = extractClientIp(req);
    const ticket = g4fLimiter.acquire(clientIp);
    if (!ticket.allowed) {
      res.setHeader('Retry-After', String(ticket.retryAfterSec));
      return res.status(429).json({
        ok: false,
        configured: true,
        provider: 'g4f',
        rateLimited: true,
        error: ticket.reason,
      });
    }

    const overallTimeoutMs = getG4fTimeoutMs();
    const deadline = Date.now() + overallTimeoutMs;
    const requestedModel = typeof req.body?.model === 'string' ? req.body.model.trim().slice(0, 80) : '';
    const reasoningEffort =
      typeof req.body?.reasoning_effort === 'string'
        ? req.body.reasoning_effort.trim().toLowerCase()
        : '';
    const wantsStream = req.body?.stream === true;
    const providers = getG4fProviders();

    try {
      const now = Date.now();
      const orderedProviders = [
        ...providers.filter((p) => {
          const cd = g4fProviderCooldowns.get(p.name);
          return !cd || cd.failUntil <= now;
        }),
        ...providers.filter((p) => {
          const cd = g4fProviderCooldowns.get(p.name);
          return cd && cd.failUntil > now;
        }),
      ];

      let lastErrMsg = 'All g4f providers failed or timed out';

      for (const provider of orderedProviders) {
        const remainingMs = deadline - Date.now();
        if (remainingMs < 700) {
          lastErrMsg = 'g4f timeout budget exceeded';
          break;
        }

        // Validate provider URL against SSRF (in case overridden via env)
        try {
          await validatePublicTargetUrl(provider.url);
        } catch {
          continue;
        }

        const modelToUse = requestedModel || provider.defaultModel;
        const payload = {
          model: modelToUse,
          messages: parsed.messages,
          stream: false,
        };
        if (['minimal', 'low', 'medium', 'high'].includes(reasoningEffort)) {
          payload.reasoning_effort = reasoningEffort;
        }

        const attemptTimeout = Math.min(remainingMs, Math.max(2500, Math.floor(overallTimeoutMs * 0.75)));
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), attemptTimeout);

        try {
          const upstream = await fetch(provider.url, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Accept: 'application/json',
              'User-Agent': BROWSER_UA,
            },
            body: JSON.stringify(payload),
            signal: controller.signal,
          });
          clearTimeout(timer);

          if (!upstream.ok) {
            lastErrMsg = `${provider.name} returned HTTP ${upstream.status}`;
            g4fProviderCooldowns.set(provider.name, {
              failUntil: Date.now() + PROVIDER_COOLDOWN_MS,
              lastError: lastErrMsg,
            });
            continue;
          }

          const data = await upstream.json().catch(() => null);
          const reply =
            data?.choices?.[0]?.message?.content ||
            data?.choices?.[0]?.text ||
            (typeof data?.reply === 'string' ? data.reply : '');

          if (!reply || typeof reply !== 'string' || !reply.trim()) {
            lastErrMsg = `${provider.name} returned empty reply`;
            g4fProviderCooldowns.set(provider.name, {
              failUntil: Date.now() + PROVIDER_COOLDOWN_MS,
              lastError: lastErrMsg,
            });
            continue;
          }

          // Clear cooldown on success
          g4fProviderCooldowns.delete(provider.name);

          if (wantsStream) {
            res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
            res.setHeader('Cache-Control', 'no-cache, no-transform');
            res.setHeader('Connection', 'keep-alive');
            res.write(
              `data: ${JSON.stringify({
                delta: reply.trim(),
                provider: 'g4f',
                upstream: provider.name,
                model: data?.model || modelToUse,
                configured: true,
              })}\n\n`
            );
            res.write('data: [DONE]\n\n');
            return res.end();
          }

          return res.json({
            ok: true,
            reply: reply.trim(),
            provider: 'g4f',
            upstream: provider.name,
            model: data?.model || modelToUse,
            configured: true,
          });
        } catch (err) {
          clearTimeout(timer);
          lastErrMsg = `${provider.name}: ${err?.name === 'AbortError' ? 'timeout' : 'network_error'}`;
          g4fProviderCooldowns.set(provider.name, {
            failUntil: Date.now() + PROVIDER_COOLDOWN_MS,
            lastError: lastErrMsg,
          });
        }
      }

      // Honest fast failure so frontend immediately moves to next fallback tier
      return res.status(502).json({
        ok: false,
        configured: false,
        provider: 'g4f',
        error: lastErrMsg,
      });
    } finally {
      ticket.release();
    }
  });

  // ==========================================================================
  // Step 6: POST /api/ai/openrouter (Developer-key relay for :free models)
  // ==========================================================================
  app.post('/api/ai/openrouter', async (req, res) => {
    const apiKey = String(process.env.OPENROUTER_API_KEY || '').trim();
    if (!apiKey) {
      return res.status(503).json({
        ok: false,
        configured: false,
        provider: 'openrouter',
        error: 'OPENROUTER_API_KEY not configured',
      });
    }

    const parsed = normalizeMessages(req.body);
    if (!parsed || parsed.error) {
      return res.status(parsed?.status || 400).json({
        ok: false,
        configured: true,
        provider: 'openrouter',
        error: parsed?.error || 'Invalid request',
      });
    }

    const clientIp = extractClientIp(req);
    const ticket = openRouterLimiter.acquire(clientIp);
    if (!ticket.allowed) {
      res.setHeader('Retry-After', String(ticket.retryAfterSec));
      return res.status(429).json({
        ok: false,
        configured: true,
        provider: 'openrouter',
        rateLimited: true,
        error: ticket.reason,
      });
    }

    const fallbackFreeModel = 'google/gemma-4-31b-it:free';
    const isAllowedFreeModel = (id) => {
      const m = String(id || '').trim().toLowerCase();
      return m === 'openrouter/free' || m.endsWith(':free');
    };
    const envDefaultModel = String(process.env.OPENROUTER_MODEL || '').trim() || fallbackFreeModel;
    const allowPaid = String(process.env.OPENROUTER_ALLOW_PAID || '').toLowerCase() === 'true';
    const requestedModel =
      typeof req.body?.model === 'string' && req.body.model.trim()
        ? req.body.model.trim().slice(0, 120)
        : '';

    // Strict paid-model guard: reject caller-supplied non-free models with HTTP 400
    // (never silently substitute and never spend shared credits on paid models).
    if (!allowPaid && requestedModel && !isAllowedFreeModel(requestedModel)) {
      ticket.release();
      return res.status(400).json({
        ok: false,
        configured: true,
        provider: 'openrouter',
        model: requestedModel,
        reasonCode: 'paid_model_blocked',
        error: '共有APIキーでは openrouter/free または :free 終端モデルのみ利用できます（課金事故防止）。',
      });
    }

    let targetModel = requestedModel || envDefaultModel;
    if (!allowPaid && !isAllowedFreeModel(targetModel)) {
      targetModel = fallbackFreeModel;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15_000);

    const reasoningEffort =
      typeof req.body?.reasoning_effort === 'string'
        ? req.body.reasoning_effort.trim().toLowerCase()
        : '';

    const callOpenRouter = async (modelId) => {
      const payload = {
        model: modelId,
        messages: parsed.messages,
        stream: false,
      };
      if (['minimal', 'low', 'medium', 'high'].includes(reasoningEffort)) {
        payload.reasoning = { effort: reasoningEffort };
      }
      return fetch('https://openrouter.ai/api/v1/chat/completions', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${apiKey}`,
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'HTTP-Referer': 'https://glassiumos.dpdns.org',
          'X-Title': 'GlassiumOS',
        },
        body: JSON.stringify(payload),
        signal: controller.signal,
      });
    };

    try {
      let upstream = await callOpenRouter(targetModel);

      // If the configured :free slug was retired (404), try one alternate live :free model.
      // NEVER retry on 429 so we do not burn shared free-tier quota.
      if (upstream.status === 404 && !allowPaid) {
        const altCandidates = [
          'google/gemma-4-31b-it:free',
          'google/gemma-4-26b-a4b-it:free',
          'nvidia/nemotron-3.5-lightning:free',
          'z-ai/glm-5.3:free',
        ].filter((m) => m !== targetModel);
        if (altCandidates.length > 0) {
          targetModel = altCandidates[0];
          upstream = await callOpenRouter(targetModel);
        }
      }
      clearTimeout(timer);

      // Pass through 429 WITHOUT retrying so we do not burn shared free quota
      if (upstream.status === 429) {
        const retryAfter = upstream.headers.get('retry-after');
        if (retryAfter) res.setHeader('Retry-After', retryAfter);
        return res.status(429).json({
          ok: false,
          configured: true,
          provider: 'openrouter',
          model: targetModel,
          rateLimited: true,
          error: 'OpenRouter free-tier rate limit reached; falling back to next provider',
        });
      }

      if (!upstream.ok) {
        const errBody = await upstream.json().catch(() => null);
        const safeErr = scrubSecret(
          errBody?.error?.message || `OpenRouter returned HTTP ${upstream.status}`,
          apiKey
        );
        return res.status(upstream.status >= 400 && upstream.status < 600 ? upstream.status : 502).json({
          ok: false,
          configured: true,
          provider: 'openrouter',
          model: targetModel,
          error: safeErr,
        });
      }

      const data = await upstream.json().catch(() => null);
      const reply = data?.choices?.[0]?.message?.content;
      if (!reply || typeof reply !== 'string' || !reply.trim()) {
        return res.status(502).json({
          ok: false,
          configured: true,
          provider: 'openrouter',
          model: data?.model || targetModel,
          error: 'OpenRouter returned an empty response',
        });
      }

      return res.json({
        ok: true,
        reply: reply.trim(),
        provider: 'openrouter',
        model: data?.model || targetModel,
        configured: true,
      });
    } catch (err) {
      clearTimeout(timer);
      const isTimeout = err?.name === 'AbortError';
      return res.status(isTimeout ? 504 : 502).json({
        ok: false,
        configured: true,
        provider: 'openrouter',
        model: targetModel,
        error: isTimeout
          ? 'OpenRouter request timed out'
          : scrubSecret('Failed to connect to OpenRouter', apiKey),
      });
    } finally {
      ticket.release();
    }
  });

  // ==========================================================================
  // Step 5 (BACK-ALL-4): POST /api/ai/kilo-ovh (Fixed destination + rate limit)
  // ==========================================================================
  const KILO_OVH_UPSTREAMS = [
    {
      name: 'kilo',
      url: 'https://api.kilo.ai/api/gateway/chat/completions',
      model: 'kilo-auto/free',
      keyEnv: 'KILO_API_KEY',
    },
    {
      name: 'ovh',
      url: 'https://oai.endpoints.kepler.ai.cloud.ovh.net/v1/chat/completions',
      model: 'gpt-oss-20b',
      keyEnv: 'OVH_AI_API_KEY',
    },
  ];

  app.post('/api/ai/kilo-ovh', async (req, res) => {
    const parsed = normalizeMessages(req.body);
    if (!parsed || parsed.error) {
      return res.status(parsed?.status || 400).json({
        ok: false,
        configured: true,
        provider: 'kilo-ovh',
        error: parsed?.error || 'Invalid request',
      });
    }

    const clientIp = extractClientIp(req);
    const ticket = kiloOvhLimiter.acquire(clientIp);
    if (!ticket.allowed) {
      res.setHeader('Retry-After', String(ticket.retryAfterSec));
      return res.status(429).json({
        ok: false,
        configured: true,
        provider: 'kilo-ovh',
        rateLimited: true,
        error: ticket.reason,
      });
    }

    const attempted = [];
    const deadline = Date.now() + 14_000;
    let lastStatus = 502;
    let lastReason = 'all_upstreams_unavailable';

    try {
      for (const upstreamCfg of KILO_OVH_UPSTREAMS) {
        const remaining = deadline - Date.now();
        if (remaining < 1000) {
          lastReason = 'timeout_budget_exceeded';
          lastStatus = 504;
          break;
        }

        const headers = {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'User-Agent': BROWSER_UA,
        };
        const optKey = String(process.env[upstreamCfg.keyEnv] || '').trim();
        if (optKey) {
          headers.Authorization = `Bearer ${optKey}`;
        }

        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), Math.min(remaining, 7500));
        attempted.push(upstreamCfg.name);

        try {
          const upstream = await fetch(upstreamCfg.url, {
            method: 'POST',
            headers,
            body: JSON.stringify({
              model: upstreamCfg.model,
              messages: parsed.messages,
              stream: false,
            }),
            signal: controller.signal,
          });
          clearTimeout(timer);

          if (upstream.status === 429) {
            lastStatus = 429;
            lastReason = `${upstreamCfg.name}_rate_limited`;
            continue;
          }

          if (upstream.status === 401 || upstream.status === 403) {
            lastStatus = upstream.status;
            lastReason = `${upstreamCfg.name}_auth_required`;
            continue;
          }

          if (!upstream.ok) {
            lastStatus = 502;
            lastReason = `${upstreamCfg.name}_http_${upstream.status}`;
            continue;
          }

          const data = await upstream.json().catch(() => null);
          const reply =
            data?.choices?.[0]?.message?.content ||
            data?.choices?.[0]?.text ||
            '';
          if (typeof reply === 'string' && reply.trim()) {
            return res.json({
              ok: true,
              reply: reply.trim(),
              provider: 'kilo-ovh',
              upstream: upstreamCfg.name,
              model: data?.model || upstreamCfg.model,
              attempted,
              configured: true,
            });
          }

          lastStatus = 502;
          lastReason = `${upstreamCfg.name}_empty_reply`;
        } catch (err) {
          clearTimeout(timer);
          lastStatus = err?.name === 'AbortError' ? 504 : 502;
          lastReason = `${upstreamCfg.name}_${err?.name === 'AbortError' ? 'timeout' : 'network_error'}`;
        }
      }

      const authOnly = lastReason.endsWith('_auth_required');
      return res.status(authOnly ? 503 : lastStatus).json({
        ok: false,
        configured: !authOnly,
        provider: 'kilo-ovh',
        attempted,
        reasonCode: lastReason,
        error: authOnly
          ? 'Kilo/OVH 上流の認証キーが未設定または拒否されました。'
          : `Kilo/OVH フォールバックが応答できませんでした (${lastReason})。`,
      });
    } finally {
      ticket.release();
    }
  });
}
