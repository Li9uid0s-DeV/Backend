/**
 * Step 2: 12 Additional Endpoints for GlassiumOS Backend
 * ----------------------------------------------------------------------------
 * 1.  GET  /api/weather
 * 2.  GET  /api/weather/search (Japanese query + suffix stripping + informative 0-hit response)
 * 3.  GET  /api/entertainment/player (non-blank styled HTML player & clear error HTML)
 * 4.  GET  /api/entertainment/video-proxy (SSRF-protected proxy & error HTML)
 * 5.  GET  /api/entertainment/tv (TMDB via env TMDB_API_KEY + TVMaze/Jikan fallback)
 * 6.  GET  /api/entertainment/embed-proxy (SSRF-protected frame-unblocking HTML proxy)
 * 7.  GET  /api/music/artist
 * 8.  GET  /api/music/album
 * 9.  POST /api/music/ai-eq
 * 10. GET  /api/music/tidal-health
 * 11. GET  /api/music/download
 * 12. POST /api/genui/generate (honest configured:false when GEMINI_API_KEY is unset)
 */

import { GoogleGenAI } from '@google/genai';
import {
  BROWSER_UA,
  BLOCKED_UPSTREAM_HEADERS,
  MAX_HTML_BYTES,
  applyCorsAndFrameHeaders,
  escapeHtml,
  stripHtmlFrameBlockers,
  validatePublicTargetUrl,
  fetchWithSafeRedirects,
  readBoundedText,
  streamUpstreamBody,
} from './security.js';
import {
  isAlbumTitleExactMatch,
  handleTidalHealthRequest,
  resolveVerifiedMusicStream,
} from './musicEngine.js';

// ============================================================================
// Weather Helpers (Open-Meteo WMO Mapping & Japanese Geocoding Normalization)
// ============================================================================
const WMO_CODE_MAP = {
  0: { en: 'Clear', ja: '快晴' },
  1: { en: 'Mainly Clear', ja: '晴れ' },
  2: { en: 'Partly Cloudy', ja: '晴れ時々曇り' },
  3: { en: 'Overcast', ja: '曇り' },
  45: { en: 'Fog', ja: '霧' },
  48: { en: 'Rime Fog', ja: '濃霧' },
  51: { en: 'Light Drizzle', ja: '小雨' },
  53: { en: 'Drizzle', ja: '霧雨' },
  55: { en: 'Dense Drizzle', ja: '強い霧雨' },
  56: { en: 'Freezing Drizzle', ja: '着氷性霧雨' },
  57: { en: 'Dense Freezing Drizzle', ja: '強い着氷性霧雨' },
  61: { en: 'Light Rain', ja: '弱い雨' },
  63: { en: 'Rain', ja: '雨' },
  65: { en: 'Heavy Rain', ja: '強い雨' },
  66: { en: 'Freezing Rain', ja: '氷雨' },
  67: { en: 'Heavy Freezing Rain', ja: '強い氷雨' },
  71: { en: 'Light Snow', ja: '小雪' },
  73: { en: 'Snow', ja: '雪' },
  75: { en: 'Heavy Snow', ja: '大雪' },
  77: { en: 'Snow Grains', ja: '霧雪' },
  80: { en: 'Rain Showers', ja: 'にわか雨' },
  81: { en: 'Moderate Showers', ja: '強い通り雨' },
  82: { en: 'Violent Showers', ja: '激しい雨' },
  85: { en: 'Snow Showers', ja: 'にわか雪' },
  86: { en: 'Heavy Snow Showers', ja: '激しい雪' },
  95: { en: 'Thunderstorm', ja: '雷雨' },
  96: { en: 'Thunderstorm with Hail', ja: '雹を伴う雷雨' },
  99: { en: 'Severe Thunderstorm', ja: '激しい雷雨' },
};

function describeWeatherCode(code) {
  return WMO_CODE_MAP[Number(code)] || { en: 'Cloudy', ja: '曇り' };
}

function buildJapaneseGeoVariants(rawQuery) {
  const cleaned = String(rawQuery || '')
    .replace(/　/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (!cleaned) return [];

  const variants = new Set([cleaned]);

  // Strip administrative suffix only when core remains >= 2 chars (prevents "京都" -> "京")
  const strippedSuffix = cleaned.replace(/(都|道|府|県|市|区|町|村)+$/u, '').trim();
  if (strippedSuffix && strippedSuffix.length >= 2) {
    variants.add(strippedSuffix);
  }

  // Open-Meteo Geocoding indexes Japanese cities primarily under "〜市" or "東京都".
  // Always expand bare or prefecture-suffixed Japanese queries so "横浜", "京都", "京都府", "東京", "大阪" all match.
  const isJa = /[\u3040-\u30ff\u4e00-\u9faf]/.test(cleaned);
  if (isJa) {
    const baseForCity =
      cleaned.length >= 3 && /[都道府県府県]$/u.test(cleaned)
        ? cleaned.replace(/[府県]$/u, '').trim()
        : cleaned;
    if (baseForCity && !/[市区町村]$/u.test(baseForCity)) {
      variants.add(`${baseForCity}市`);
      if (!/[都道府県]$/u.test(baseForCity)) {
        variants.add(`${baseForCity}都`);
      }
    }
    if (cleaned === '東京') variants.add('東京都');
    if (cleaned === '京都' || cleaned === '京都府') variants.add('京都市');
    if (cleaned === '大阪' || cleaned === '大阪府') variants.add('大阪市');
    if (cleaned === '北海道') variants.add('札幌市');
    if (cleaned === '沖縄' || cleaned === '沖縄県') variants.add('那覇市');
  }

  // Handle Prefecture + City/Ward compounds like "神奈川県横浜市" or "東京都渋谷区"
  const prefMatch = cleaned.match(/^(.+?[都道府県])(.+)$/u);
  if (prefMatch) {
    const pref = prefMatch[1].replace(/[都道府県]$/u, '').trim();
    const locality = prefMatch[2].trim();
    const localityCore = locality.replace(/[市区町村]$/u, '').trim();
    if (locality) variants.add(locality);
    if (localityCore && localityCore.length >= 2) {
      variants.add(localityCore);
      variants.add(`${localityCore}市`);
    }
    if (pref && pref.length >= 2) variants.add(pref);
  }

  return Array.from(variants).filter(Boolean).slice(0, 5);
}

async function geocodeLocations(rawQuery, limit = 10) {
  const variants = buildJapaneseGeoVariants(rawQuery);
  if (variants.length === 0) return [];

  const seen = new Map();
  const isJaQuery = /[\u3040-\u30ff\u4e00-\u9faf]/.test(String(rawQuery || ''));

  for (const term of variants) {
    const langs = isJaQuery ? ['ja'] : ['en'];
    for (const language of langs) {
      try {
        const url = `https://geocoding-api.open-meteo.com/v1/search?name=${encodeURIComponent(
          term
        )}&count=${Math.min(limit, 15)}&language=${language}&format=json`;
        const resp = await fetch(url, {
          headers: { 'User-Agent': BROWSER_UA, Accept: 'application/json' },
          signal: AbortSignal.timeout(6000),
        });
        if (!resp.ok) continue;
        const data = await resp.json();
        const items = Array.isArray(data?.results) ? data.results : [];
        for (const item of items) {
          if (typeof item.latitude !== 'number' || typeof item.longitude !== 'number') continue;
          const key = `${item.latitude.toFixed(2)},${item.longitude.toFixed(2)}`;
          const existing = seen.get(key);
          if (existing && (existing.population || 0) >= (item.population || 0)) continue;
          const parts = [item.name, item.admin1, item.country].filter(Boolean);
          seen.set(key, {
            id: item.id ?? key,
            name: item.name,
            displayName: parts.join(', '),
            admin1: item.admin1 || '',
            country: item.country || '',
            countryCode: item.country_code || '',
            lat: item.latitude,
            lon: item.longitude,
            latitude: item.latitude,
            longitude: item.longitude,
            timezone: item.timezone || 'auto',
            population: item.population || 0,
          });
        }
      } catch {
        // try next variant
      }
    }
  }

  // Fallback to English geocoding only if Japanese queries returned zero results
  if (seen.size === 0 && isJaQuery) {
    try {
      const url = `https://geocoding-api.open-meteo.com/v1/search?name=${encodeURIComponent(
        variants[0]
      )}&count=${Math.min(limit, 15)}&language=en&format=json`;
      const resp = await fetch(url, {
        headers: { 'User-Agent': BROWSER_UA, Accept: 'application/json' },
        signal: AbortSignal.timeout(6000),
      });
      if (resp.ok) {
        const data = await resp.json();
        const items = Array.isArray(data?.results) ? data.results : [];
        for (const item of items) {
          if (typeof item.latitude !== 'number' || typeof item.longitude !== 'number') continue;
          const key = `${item.latitude.toFixed(2)},${item.longitude.toFixed(2)}`;
          if (seen.has(key)) continue;
          const parts = [item.name, item.admin1, item.country].filter(Boolean);
          seen.set(key, {
            id: item.id ?? key,
            name: item.name,
            displayName: parts.join(', '),
            admin1: item.admin1 || '',
            country: item.country || '',
            countryCode: item.country_code || '',
            lat: item.latitude,
            lon: item.longitude,
            latitude: item.latitude,
            longitude: item.longitude,
            timezone: item.timezone || 'auto',
            population: item.population || 0,
          });
        }
      }
    } catch {
      // ignore
    }
  }

  // Prioritize Japanese locations when user searched in Japanese, then sort by population descending
  return Array.from(seen.values())
    .sort((a, b) => {
      if (isJaQuery) {
        const aJp = a.countryCode === 'JP' ? 1 : 0;
        const bJp = b.countryCode === 'JP' ? 1 : 0;
        if (aJp !== bJp) return bJp - aJp;
      }
      return (b.population || 0) - (a.population || 0);
    })
    .slice(0, limit);
}

// ============================================================================
// Styled Error & Player HTML Renderers (Never Blank Black Screen)
// ============================================================================
function renderPlayerErrorHtml(title, detail) {
  return `<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>${escapeHtml(title)}</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100vh; display: flex; align-items: center; justify-content: center;
      background: radial-gradient(circle at top, #1b2438 0%, #090d16 70%);
      color: #f1f5f9; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      padding: 24px;
    }
    .card {
      max-width: 520px; width: 100%; padding: 24px 28px; border-radius: 16px;
      background: rgba(15, 23, 42, 0.88); border: 1px solid rgba(148, 163, 184, 0.25);
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.5);
    }
    .badge {
      display: inline-block; font-size: 12px; font-weight: 600; color: #fda4af;
      background: rgba(244, 63, 94, 0.16); border: 1px solid rgba(244, 63, 94, 0.35);
      padding: 4px 10px; border-radius: 999px; margin-bottom: 12px;
    }
    h1 { font-size: 18px; margin-bottom: 10px; line-height: 1.4; }
    p { font-size: 14px; color: #cbd5e1; line-height: 1.6; }
  </style>
</head>
<body>
  <div class="card" role="alert">
    <div class="badge">Glassium Entertainment Player</div>
    <h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(detail)}</p>
  </div>
</body>
</html>`;
}

function renderEntertainmentPlayerHtml({ title, sources }) {
  const safeSources = sources.map((s) => ({
    label: String(s.label || 'Source'),
    url: String(s.url || ''),
  }));
  const firstUrl = safeSources[0]?.url || '';
  const buttonsHtml = safeSources
    .map(
      (s, idx) =>
        `<button type="button" class="src-btn${idx === 0 ? ' active' : ''}" data-url="${escapeHtml(
          s.url
        )}">${escapeHtml(s.label)}</button>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>${escapeHtml(title || 'Glassium Player')}</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    html, body { width: 100%; height: 100%; background: #05070d; color: #e2e8f0; font-family: system-ui, sans-serif; overflow: hidden; }
    .wrap { display: flex; flex-direction: column; width: 100%; height: 100%; }
    .bar {
      display: flex; align-items: center; justify-content: space-between; gap: 8px;
      padding: 6px 10px; background: rgba(15, 23, 42, 0.95);
      border-bottom: 1px solid rgba(148, 163, 184, 0.2); font-size: 12px;
    }
    .title { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; font-weight: 600; }
    .sources { display: flex; gap: 6px; flex-shrink: 0; }
    .src-btn {
      background: rgba(51, 65, 85, 0.8); color: #e2e8f0; border: 1px solid rgba(148, 163, 184, 0.3);
      border-radius: 6px; padding: 3px 8px; font-size: 11px; cursor: pointer;
    }
    .src-btn.active { background: #2563eb; border-color: #60a5fa; color: #fff; }
    .stage { position: relative; flex: 1; width: 100%; background: #000; }
    iframe { width: 100%; height: 100%; border: 0; display: block; background: #000; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="bar">
      <div class="title">${escapeHtml(title || 'Glassium Entertainment')}</div>
      <div class="sources">${buttonsHtml}</div>
    </div>
    <div class="stage">
      <iframe
        id="playerFrame"
        src="${escapeHtml(firstUrl)}"
        allow="autoplay; fullscreen; encrypted-media; picture-in-picture"
        allowfullscreen
        referrerpolicy="no-referrer"
      ></iframe>
    </div>
  </div>
  <script>
    (function () {
      var frame = document.getElementById('playerFrame');
      var btns = document.querySelectorAll('.src-btn');
      btns.forEach(function (btn) {
        btn.addEventListener('click', function () {
          btns.forEach(function (b) { b.classList.remove('active'); });
          btn.classList.add('active');
          var nextUrl = btn.getAttribute('data-url');
          if (nextUrl) frame.src = nextUrl;
        });
      });
    })();
  </script>
</body>
</html>`;
}

// ============================================================================
// AI Equalizer Deterministic Presets (Fallback when GEMINI_API_KEY is unset)
// ============================================================================
const EQ_FREQUENCIES = [32, 64, 125, 250, 500, 1000, 2000, 4000, 8000, 16000];

const EQ_PRESET_LIBRARY = {
  bass: { name: 'Deep Bass Boost', preamp: -2, gains: [6, 5, 3, 1, 0, -1, 0, 1, 2, 2] },
  vocal: { name: 'Crystal Vocal', preamp: -1, gains: [-2, -1, 0, 1, 3, 4, 4, 3, 1, 0] },
  rock: { name: 'Studio Rock', preamp: -1, gains: [4, 3, 1, -1, -1, 1, 3, 4, 4, 3] },
  jazz: { name: 'Warm Jazz Club', preamp: 0, gains: [2, 2, 1, 2, -1, -1, 0, 2, 3, 2] },
  classical: { name: 'Concert Hall Classical', preamp: 0, gains: [1, 1, 0, 0, 0, 0, 1, 2, 3, 4] },
  edm: { name: 'Club Electronic', preamp: -2, gains: [6, 5, 2, -1, -2, 0, 2, 4, 5, 4] },
  lofi: { name: 'Cozy Lo-Fi Chill', preamp: 0, gains: [3, 3, 2, 1, 0, -1, -2, -3, -4, -5] },
  anime: { name: 'J-Pop / Anime Clear', preamp: -1, gains: [3, 2, 1, 0, 1, 2, 3, 4, 4, 3] },
  flat: { name: 'Balanced Reference', preamp: 0, gains: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0] },
};

function selectDeterministicEqPreset(inputText) {
  const q = String(inputText || '').toLowerCase();
  if (/bass|重低音|低音|hip|rap|trap/.test(q)) return EQ_PRESET_LIBRARY.bass;
  if (/vocal|ボーカル|声|歌|ballad|バラード/.test(q)) return EQ_PRESET_LIBRARY.vocal;
  if (/rock|metal|ロック|メタル|バンド/.test(q)) return EQ_PRESET_LIBRARY.rock;
  if (/jazz|ジャズ|soul|r&b/.test(q)) return EQ_PRESET_LIBRARY.jazz;
  if (/classic|クラシック|orchestra|piano|ピアノ/.test(q)) return EQ_PRESET_LIBRARY.classical;
  if (/edm|electronic|dance|club|techno|ハウス|テクノ/.test(q)) return EQ_PRESET_LIBRARY.edm;
  if (/lofi|lo-fi|chill|sleep|リラックス|作業/.test(q)) return EQ_PRESET_LIBRARY.lofi;
  if (/anime|j-pop|jpop|アニメ|ボカロ|pop/.test(q)) return EQ_PRESET_LIBRARY.anime;
  return EQ_PRESET_LIBRARY.flat;
}

// ============================================================================
// Register all 12 Step-2 Routes (Music verification & Tidal health via musicEngine.js)
// ============================================================================
export function registerExtraRoutes(app, { getServerOrigin }) {
  // 1. GET /api/weather
  app.get('/api/weather', async (req, res) => {
    try {
      let lat = Number.parseFloat(String(req.query.lat ?? req.query.latitude ?? ''));
      let lon = Number.parseFloat(String(req.query.lon ?? req.query.lng ?? req.query.longitude ?? ''));
      let locationName = String(req.query.city || req.query.location || req.query.name || req.query.q || '').trim();

      if ((!Number.isFinite(lat) || !Number.isFinite(lon)) && locationName) {
        const matches = await geocodeLocations(locationName, 1);
        if (matches.length > 0) {
          lat = matches[0].lat;
          lon = matches[0].lon;
          locationName = matches[0].displayName || matches[0].name;
        }
      }

      if (!Number.isFinite(lat) || !Number.isFinite(lon)) {
        lat = 35.6762;
        lon = 139.6503;
        if (!locationName) locationName = '東京, 日本';
      }

      const forecastUrl =
        `https://api.open-meteo.com/v1/forecast?latitude=${encodeURIComponent(lat)}&longitude=${encodeURIComponent(lon)}` +
        `&current=temperature_2m,relative_humidity_2m,apparent_temperature,weather_code,wind_speed_10m` +
        `&daily=weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max` +
        `&timezone=auto&forecast_days=7`;

      const upstream = await fetch(forecastUrl, {
        headers: { 'User-Agent': BROWSER_UA, Accept: 'application/json' },
        signal: AbortSignal.timeout(8000),
      });

      if (!upstream.ok) {
        return res.status(502).json({ ok: false, error: `Weather upstream returned ${upstream.status}` });
      }

      const data = await upstream.json();
      const cur = data?.current || {};
      const dailyRaw = data?.daily || {};
      const times = Array.isArray(dailyRaw.time) ? dailyRaw.time : [];
      const maxArr = Array.isArray(dailyRaw.temperature_2m_max) ? dailyRaw.temperature_2m_max : [];
      const minArr = Array.isArray(dailyRaw.temperature_2m_min) ? dailyRaw.temperature_2m_min : [];
      const codeArr = Array.isArray(dailyRaw.weather_code) ? dailyRaw.weather_code : [];
      const precipArr = Array.isArray(dailyRaw.precipitation_probability_max)
        ? dailyRaw.precipitation_probability_max
        : [];

      const daily = times.map((dateStr, idx) => {
        const w = describeWeatherCode(codeArr[idx]);
        return {
          date: dateStr,
          weatherCode: codeArr[idx] ?? 0,
          condition: w.ja,
          conditionEn: w.en,
          high: typeof maxArr[idx] === 'number' ? Math.round(maxArr[idx]) : null,
          low: typeof minArr[idx] === 'number' ? Math.round(minArr[idx]) : null,
          precipitationProbability: precipArr[idx] ?? 0,
        };
      });

      const curWeather = describeWeatherCode(cur.weather_code);
      const temp = typeof cur.temperature_2m === 'number' ? Math.round(cur.temperature_2m * 10) / 10 : null;
      const high = daily[0]?.high ?? (temp !== null ? Math.round(temp + 3) : null);
      const low = daily[0]?.low ?? (temp !== null ? Math.round(temp - 3) : null);

      return res.json({
        ok: true,
        location: locationName || `${lat.toFixed(2)}, ${lon.toFixed(2)}`,
        lat,
        lon,
        timezone: data?.timezone || 'Asia/Tokyo',
        temp,
        temperature: temp,
        feelsLike: typeof cur.apparent_temperature === 'number' ? Math.round(cur.apparent_temperature * 10) / 10 : temp,
        humidity: typeof cur.relative_humidity_2m === 'number' ? Math.round(cur.relative_humidity_2m) : null,
        windSpeed: typeof cur.wind_speed_10m === 'number' ? Math.round(cur.wind_speed_10m * 10) / 10 : null,
        weatherCode: cur.weather_code ?? 0,
        condition: curWeather.ja,
        conditionEn: curWeather.en,
        high,
        low,
        daily,
        updatedAt: Date.now(),
      });
    } catch (err) {
      return res.status(502).json({
        ok: false,
        error: '天気データの取得に失敗しました',
        detail: err?.message || String(err),
      });
    }
  });

  // 2. GET /api/weather/search
  app.get('/api/weather/search', async (req, res) => {
    const query = String(req.query.q || req.query.query || req.query.name || '').trim();
    if (!query) {
      return res.status(400).json({
        ok: false,
        found: false,
        message: '検索キーワード（q）を指定してください',
        results: [],
      });
    }

    try {
      const results = await geocodeLocations(query, 10);
      if (results.length === 0) {
        return res.json({
          ok: true,
          found: false,
          query,
          message: `「${query}」に一致する地域が見つかりませんでした`,
          results: [],
        });
      }

      return res.json({
        ok: true,
        found: true,
        query,
        count: results.length,
        results,
      });
    } catch (err) {
      return res.status(502).json({
        ok: false,
        found: false,
        query,
        message: '地域検索サービスに接続できませんでした',
        error: err?.message || String(err),
        results: [],
      });
    }
  });

  // 3. GET /api/entertainment/player
  app.get('/api/entertainment/player', async (req, res) => {
    applyCorsAndFrameHeaders(req, res);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');

    const tmdbId = String(req.query.tmdbId || req.query.id || '').replace(/[^0-9]/g, '');
    const imdbId = String(req.query.imdbId || '').replace(/[^a-zA-Z0-9]/g, '');
    const youtubeId = String(req.query.youtubeId || req.query.yt || '').replace(/[^a-zA-Z0-9_-]/g, '');
    const rawUrl = String(req.query.url || '').trim();
    const mediaType = String(req.query.type || 'movie').toLowerCase() === 'tv' ? 'tv' : 'movie';
    const season = Math.max(1, Number.parseInt(String(req.query.season || '1'), 10) || 1);
    const episode = Math.max(1, Number.parseInt(String(req.query.episode || '1'), 10) || 1);
    const title = String(req.query.title || '').slice(0, 120);

    const sources = [];

    if (youtubeId) {
      sources.push({
        label: 'YouTube',
        url: `https://www.youtube-nocookie.com/embed/${encodeURIComponent(youtubeId)}?autoplay=1&rel=0`,
      });
    }

    if (tmdbId) {
      if (mediaType === 'tv') {
        sources.push(
          { label: 'Server 1 (VidSrc)', url: `https://vidsrc.cc/v2/embed/tv/${tmdbId}/${season}/${episode}` },
          { label: 'Server 2 (Embed)', url: `https://vidsrc.to/embed/tv/${tmdbId}/${season}/${episode}` },
          { label: 'Server 3 (Multi)', url: `https://multiembed.mov/?video_id=${tmdbId}&tmdb=1&s=${season}&e=${episode}` }
        );
      } else {
        sources.push(
          { label: 'Server 1 (VidSrc)', url: `https://vidsrc.cc/v2/embed/movie/${tmdbId}` },
          { label: 'Server 2 (Embed)', url: `https://vidsrc.to/embed/movie/${tmdbId}` },
          { label: 'Server 3 (Multi)', url: `https://multiembed.mov/?video_id=${tmdbId}&tmdb=1` }
        );
      }
    } else if (imdbId && /^tt\d{5,}$/i.test(imdbId)) {
      if (mediaType === 'tv') {
        sources.push(
          { label: 'Server 1 (VidSrc)', url: `https://vidsrc.to/embed/tv/${imdbId}/${season}/${episode}` },
          { label: 'Server 2 (Multi)', url: `https://multiembed.mov/?video_id=${imdbId}&s=${season}&e=${episode}` }
        );
      } else {
        sources.push(
          { label: 'Server 1 (VidSrc)', url: `https://vidsrc.to/embed/movie/${imdbId}` },
          { label: 'Server 2 (Multi)', url: `https://multiembed.mov/?video_id=${imdbId}` }
        );
      }
    }

    if (rawUrl) {
      try {
        const safeUrl = await validatePublicTargetUrl(rawUrl);
        sources.unshift({ label: 'Direct Source', url: safeUrl.toString() });
      } catch {
        return res
          .status(400)
          .send(
            renderPlayerErrorHtml(
              '再生URLが無効または許可されていません',
              '指定された外部URLは安全基準（http/https の公開ホスト）を満たしていないためブロックされました。'
            )
          );
      }
    }

    if (sources.length === 0) {
      return res
        .status(400)
        .send(
          renderPlayerErrorHtml(
            '再生できる作品IDが指定されていません',
            'tmdbId、imdbId、youtubeId、または有効な url パラメータが必要です。作品を選び直してからもう一度お試しください。'
          )
        );
    }

    return res.status(200).send(renderEntertainmentPlayerHtml({ title, sources }));
  });

  // 4. GET /api/entertainment/video-proxy
  app.get('/api/entertainment/video-proxy', async (req, res) => {
    applyCorsAndFrameHeaders(req, res);
    const rawUrl = String(req.query.url || req.query.src || '').trim();

    if (!rawUrl) {
      // Allow direct fallback via tmdbId/imdbId/youtubeId to the player HTML
      if (req.query.tmdbId || req.query.imdbId || req.query.youtubeId) {
        const qs = new URLSearchParams(req.query).toString();
        return res.redirect(302, `/api/entertainment/player?${qs}`);
      }
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      return res
        .status(400)
        .send(
          renderPlayerErrorHtml(
            '動画ソースURLが指定されていません',
            'video-proxy には有効な url パラメータが必要です。'
          )
        );
    }

    let safeTarget;
    try {
      safeTarget = await validatePublicTargetUrl(rawUrl);
    } catch (err) {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      return res
        .status(400)
        .send(renderPlayerErrorHtml('無効な動画URLです', err?.message || 'URL validation failed'));
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15000);
    const onClose = () => controller.abort();
    req.on('close', onClose);

    try {
      const headers = {
        'User-Agent': BROWSER_UA,
        Accept: req.headers.accept || '*/*',
        Referer: `${safeTarget.origin}/`,
      };
      if (req.headers.range) headers.Range = String(req.headers.range);

      const { response: upstream, finalUrl } = await fetchWithSafeRedirects(
        safeTarget,
        { headers },
        controller.signal
      );
      clearTimeout(timer);
      req.off('close', onClose);

      const ct = upstream.headers.get('content-type') || 'application/octet-stream';
      applyCorsAndFrameHeaders(req, res);

      if (ct.includes('text/html')) {
        const html = await readBoundedText(upstream.body, MAX_HTML_BYTES);
        const cleaned = stripHtmlFrameBlockers(html).replace(
          /<head([^>]*)>/i,
          `<head$1><base href="${escapeHtml(finalUrl.toString())}">`
        );
        res.status(upstream.status);
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        return res.send(cleaned);
      }

      res.status(upstream.status);
      for (const [k, v] of upstream.headers.entries()) {
        if (BLOCKED_UPSTREAM_HEADERS.has(k.toLowerCase())) continue;
        res.setHeader(k, v);
      }
      res.setHeader('X-Final-Url', finalUrl.toString());
      return streamUpstreamBody(upstream, req, res, controller);
    } catch (err) {
      clearTimeout(timer);
      req.off('close', onClose);
      if (!res.headersSent) {
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        return res
          .status(502)
          .send(
            renderPlayerErrorHtml(
              '動画ソースの読み込みに失敗しました',
              `上流サーバーから応答を得られませんでした（${err?.message || 'network error'}）。別ソースへ切り替えてお試しください。`
            )
          );
      }
    }
  });

  // 5. GET /api/entertainment/tv
  app.get('/api/entertainment/tv', async (req, res) => {
    const id = String(req.query.id || req.query.tmdbId || '').replace(/[^0-9]/g, '');
    const q = String(req.query.q || req.query.name || req.query.title || '').trim();
    const tmdbApiKey = String(process.env.TMDB_API_KEY || '').trim();

    if (!id && !q) {
      return res.status(400).json({ ok: false, error: 'id (tmdbId) or q parameter is required' });
    }

    // Prefer TMDB if TMDB_API_KEY is set via environment variable (never hardcoded)
    if (tmdbApiKey && id) {
      try {
        const url = `https://api.themoviedb.org/3/tv/${encodeURIComponent(id)}?api_key=${encodeURIComponent(
          tmdbApiKey
        )}&language=ja-JP`;
        const resp = await fetch(url, {
          headers: { 'User-Agent': BROWSER_UA, Accept: 'application/json' },
          signal: AbortSignal.timeout(7000),
        });
        if (resp.ok) {
          const tv = await resp.json();
          return res.json({
            ok: true,
            source: 'tmdb',
            id: tv.id,
            tmdbId: tv.id,
            title: tv.name || tv.original_name,
            name: tv.name || tv.original_name,
            overview: tv.overview || '',
            posterUrl: tv.poster_path ? `https://image.tmdb.org/t/p/w500${tv.poster_path}` : '',
            backdropUrl: tv.backdrop_path ? `https://image.tmdb.org/t/p/w1280${tv.backdrop_path}` : '',
            rating: tv.vote_average ?? null,
            status: tv.status || '',
            firstAirDate: tv.first_air_date || '',
            numberOfSeasons: tv.number_of_seasons || (tv.seasons?.length ?? 1),
            numberOfEpisodes: tv.number_of_episodes || 0,
            genres: Array.isArray(tv.genres) ? tv.genres.map((g) => g.name) : [],
            seasons: Array.isArray(tv.seasons)
              ? tv.seasons
                  .filter((s) => s.season_number >= 1)
                  .map((s) => ({
                    seasonNumber: s.season_number,
                    name: s.name || `Season ${s.season_number}`,
                    episodeCount: s.episode_count || 12,
                    airDate: s.air_date || '',
                    posterUrl: s.poster_path ? `https://image.tmdb.org/t/p/w300${s.poster_path}` : '',
                  }))
              : [],
          });
        }
      } catch {
        // fall through to public metadata fallback
      }
    }

    // Public fallback (TVMaze by name or ID) so TV details work even without TMDB_API_KEY
    try {
      const lookupUrl = q
        ? `https://api.tvmaze.com/singlesearch/shows?q=${encodeURIComponent(q)}&embed=episodes`
        : `https://api.tvmaze.com/shows/${encodeURIComponent(id)}?embed=episodes`;
      const resp = await fetch(lookupUrl, {
        headers: { 'User-Agent': BROWSER_UA, Accept: 'application/json' },
        signal: AbortSignal.timeout(7000),
      });
      if (resp.ok) {
        const show = await resp.json();
        const episodes = Array.isArray(show?._embedded?.episodes) ? show._embedded.episodes : [];
        const seasonMap = new Map();
        for (const ep of episodes) {
          const sn = Number(ep.season) || 1;
          if (!seasonMap.has(sn)) {
            seasonMap.set(sn, { seasonNumber: sn, name: `Season ${sn}`, episodeCount: 0, episodes: [] });
          }
          const bucket = seasonMap.get(sn);
          bucket.episodeCount += 1;
          bucket.episodes.push({
            episodeNumber: ep.number,
            name: ep.name || `Episode ${ep.number}`,
            airDate: ep.airdate || '',
            runtime: ep.runtime || null,
          });
        }
        const seasons = Array.from(seasonMap.values()).sort((a, b) => a.seasonNumber - b.seasonNumber);
        return res.json({
          ok: true,
          source: 'tvmaze',
          id: show.id,
          tmdbId: Number(id) || show.id,
          title: show.name,
          name: show.name,
          overview: String(show.summary || '').replace(/<[^>]+>/g, ''),
          posterUrl: show.image?.original || show.image?.medium || '',
          backdropUrl: show.image?.original || '',
          rating: show.rating?.average ?? null,
          status: show.status || '',
          firstAirDate: show.premiered || '',
          numberOfSeasons: seasons.length || 1,
          numberOfEpisodes: episodes.length,
          genres: Array.isArray(show.genres) ? show.genres : [],
          seasons: seasons.length > 0 ? seasons : [{ seasonNumber: 1, name: 'Season 1', episodeCount: 12 }],
        });
      }
    } catch {
      // fall through
    }

    // Minimal safe structured fallback when TMDB key is unset and TVMaze has no matching ID
    return res.json({
      ok: true,
      source: 'fallback',
      tmdbConfigured: Boolean(tmdbApiKey),
      id: id ? Number(id) : null,
      tmdbId: id ? Number(id) : null,
      title: q || `TV Series #${id}`,
      name: q || `TV Series #${id}`,
      overview: tmdbApiKey
        ? '番組詳細を取得できませんでした。'
        : 'TMDB_API_KEY が未設定のため簡易シーズン情報で応答しています。',
      posterUrl: '',
      numberOfSeasons: 1,
      seasons: [{ seasonNumber: 1, name: 'Season 1', episodeCount: 12 }],
    });
  });

  // 6. GET /api/entertainment/embed-proxy
  app.get('/api/entertainment/embed-proxy', async (req, res) => {
    applyCorsAndFrameHeaders(req, res);
    const rawUrl = String(req.query.url || req.query.target || '').trim();
    if (!rawUrl) {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      return res
        .status(400)
        .send(renderPlayerErrorHtml('埋め込みURLが指定されていません', 'url パラメータを指定してください。'));
    }

    let safeTarget;
    try {
      safeTarget = await validatePublicTargetUrl(rawUrl);
    } catch (err) {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
      return res
        .status(400)
        .send(renderPlayerErrorHtml('埋め込みURLがブロックされました', err?.message || 'Blocked URL'));
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    const onClose = () => controller.abort();
    req.on('close', onClose);

    try {
      const { response: upstream, finalUrl } = await fetchWithSafeRedirects(
        safeTarget,
        {
          headers: {
            'User-Agent': BROWSER_UA,
            Accept: 'text/html,application/xhtml+xml,*/*;q=0.9',
            Referer: `${safeTarget.origin}/`,
          },
        },
        controller.signal
      );
      clearTimeout(timer);
      req.off('close', onClose);

      const ct = upstream.headers.get('content-type') || 'text/html; charset=utf-8';
      applyCorsAndFrameHeaders(req, res);

      if (ct.includes('text/html') || ct.includes('application/xhtml')) {
        const html = await readBoundedText(upstream.body, MAX_HTML_BYTES);
        let rewritten = stripHtmlFrameBlockers(html);
        if (/<head[^>]*>/i.test(rewritten)) {
          rewritten = rewritten.replace(
            /<head([^>]*)>/i,
            `<head$1><base href="${escapeHtml(finalUrl.toString())}">`
          );
        } else {
          rewritten = `<base href="${escapeHtml(finalUrl.toString())}">` + rewritten;
        }
        res.status(upstream.status);
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.setHeader('X-Final-Url', finalUrl.toString());
        return res.send(rewritten);
      }

      res.status(upstream.status);
      for (const [k, v] of upstream.headers.entries()) {
        if (BLOCKED_UPSTREAM_HEADERS.has(k.toLowerCase())) continue;
        res.setHeader(k, v);
      }
      return streamUpstreamBody(upstream, req, res, controller);
    } catch (err) {
      clearTimeout(timer);
      req.off('close', onClose);
      if (!res.headersSent) {
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        return res
          .status(502)
          .send(
            renderPlayerErrorHtml(
              '埋め込みページの取得に失敗しました',
              err?.message || 'Upstream embed server unreachable'
            )
          );
      }
    }
  });

  // 7. GET /api/music/artist
  app.get('/api/music/artist', async (req, res) => {
    const id = String(req.query.id || req.query.artistId || '').replace(/[^0-9]/g, '');
    const name = String(req.query.name || req.query.artist || req.query.q || '').trim();
    if (!id && !name) {
      return res.status(400).json({ ok: false, error: 'name or id parameter is required' });
    }

    try {
      let artistInfo = null;
      let topTracks = [];
      let albums = [];

      // Query iTunes Lookup (by ID) or Search (by name)
      const itunesUrl = id
        ? `https://itunes.apple.com/lookup?id=${encodeURIComponent(id)}&entity=song,album&limit=15&country=JP`
        : `https://itunes.apple.com/search?term=${encodeURIComponent(name)}&entity=song&limit=15&country=JP`;

      const [itRes, dzRes] = await Promise.allSettled([
        fetch(itunesUrl, { headers: { 'User-Agent': BROWSER_UA }, signal: AbortSignal.timeout(6000) }),
        name
          ? fetch(`https://api.deezer.com/search/artist?q=${encodeURIComponent(name)}&limit=1`, {
              headers: { 'User-Agent': BROWSER_UA },
              signal: AbortSignal.timeout(5000),
            })
          : Promise.resolve(null),
      ]);

      let dzArtist = null;
      if (dzRes.status === 'fulfilled' && dzRes.value?.ok) {
        const dzData = await dzRes.value.json().catch(() => null);
        dzArtist = dzData?.data?.[0] || null;
      }

      if (itRes.status === 'fulfilled' && itRes.value?.ok) {
        const itData = await itRes.value.json().catch(() => ({ results: [] }));
        const rows = Array.isArray(itData?.results) ? itData.results : [];
        const albumSeen = new Map();

        for (const item of rows) {
          if (item.wrapperType === 'artist' && !artistInfo) {
            artistInfo = {
              id: String(item.artistId || id || ''),
              name: item.artistName || name,
              genre: item.primaryGenreName || '',
            };
          } else if (item.wrapperType === 'collection') {
            const cid = String(item.collectionId);
            if (!albumSeen.has(cid)) {
              albumSeen.set(cid, {
                id: cid,
                title: item.collectionName,
                artist: item.artistName,
                artwork: (item.artworkUrl100 || '').replace('100x100bb', '600x600bb'),
                releaseDate: item.releaseDate || '',
                trackCount: item.trackCount || 0,
              });
            }
          } else if (item.wrapperType === 'track') {
            if (!artistInfo) {
              artistInfo = {
                id: String(item.artistId || id || ''),
                name: item.artistName || name,
                genre: item.primaryGenreName || '',
              };
            }
            const art = (item.artworkUrl100 || '').replace('100x100bb', '600x600bb');
            topTracks.push({
              id: `itunes_${item.trackId}`,
              trackId: item.trackId,
              title: item.trackName,
              artist: item.artistName,
              album: item.collectionName || '',
              albumId: item.collectionId ? String(item.collectionId) : '',
              artwork: art,
              duration: item.trackTimeMillis ? Math.round(item.trackTimeMillis / 1000) : 0,
              previewUrl: item.previewUrl || '',
            });
            if (item.collectionId && !albumSeen.has(String(item.collectionId))) {
              albumSeen.set(String(item.collectionId), {
                id: String(item.collectionId),
                title: item.collectionName || '',
                artist: item.artistName || '',
                artwork: art,
                releaseDate: item.releaseDate || '',
                trackCount: item.trackCount || 0,
              });
            }
          }
        }
        albums = Array.from(albumSeen.values()).slice(0, 12);
      }

      const resolvedName = artistInfo?.name || dzArtist?.name || name || `Artist #${id}`;
      const image =
        dzArtist?.picture_xl ||
        dzArtist?.picture_big ||
        topTracks[0]?.artwork ||
        albums[0]?.artwork ||
        '';

      return res.json({
        ok: true,
        id: artistInfo?.id || (dzArtist?.id ? String(dzArtist.id) : id || resolvedName),
        name: resolvedName,
        image,
        artwork: image,
        genre: artistInfo?.genre || '',
        fans: dzArtist?.nb_fan ?? null,
        topTracks: topTracks.slice(0, 12),
        tracks: topTracks.slice(0, 12),
        albums,
      });
    } catch (err) {
      return res.status(502).json({
        ok: false,
        error: 'アーティスト情報の取得に失敗しました',
        detail: err?.message || String(err),
      });
    }
  });

  // 8. GET /api/music/album
  app.get('/api/music/album', async (req, res) => {
    const id = String(req.query.id || req.query.collectionId || req.query.albumId || '').replace(/[^0-9]/g, '');
    const name = String(req.query.name || req.query.album || req.query.q || '').trim();
    const artist = String(req.query.artist || '').trim();

    if (!id && !name) {
      return res.status(400).json({ ok: false, error: 'id or name parameter is required' });
    }

    try {
      let collectionId = id;
      if (!collectionId && name) {
        const searchTerm = [name, artist].filter(Boolean).join(' ');
        const sRes = await fetch(
          `https://itunes.apple.com/search?term=${encodeURIComponent(searchTerm)}&entity=album&limit=10&country=JP`,
          { headers: { 'User-Agent': BROWSER_UA }, signal: AbortSignal.timeout(6000) }
        );
        if (sRes.ok) {
          const sData = await sRes.json().catch(() => ({ results: [] }));
          const results = Array.isArray(sData?.results) ? sData.results : [];
          const exactHit = results.find((item) => {
            if (!item?.collectionId || !isAlbumTitleExactMatch(name, item.collectionName)) return false;
            if (!artist) return true;
            const a1 = String(artist).toLowerCase();
            const a2 = String(item.artistName || '').toLowerCase();
            return a2.includes(a1) || a1.includes(a2);
          });
          if (exactHit?.collectionId) {
            collectionId = String(exactHit.collectionId);
          }
        }
      }

      if (!collectionId) {
        return res.status(404).json({
          ok: false,
          reasonCode: 'album_exact_match_not_found',
          error: 'Album not found (exact title match required)',
          tracks: [],
        });
      }

      const lRes = await fetch(
        `https://itunes.apple.com/lookup?id=${encodeURIComponent(collectionId)}&entity=song&country=JP`,
        { headers: { 'User-Agent': BROWSER_UA }, signal: AbortSignal.timeout(7000) }
      );
      if (!lRes.ok) {
        return res.status(502).json({ ok: false, error: `Album lookup failed (${lRes.status})`, tracks: [] });
      }

      const data = await lRes.json();
      const rows = Array.isArray(data?.results) ? data.results : [];
      const albumRow = rows.find((r) => r.wrapperType === 'collection') || rows[0];
      if (!albumRow) {
        return res.status(404).json({ ok: false, error: 'Album not found', tracks: [] });
      }

      const artwork = (albumRow.artworkUrl100 || '').replace('100x100bb', '600x600bb');
      const tracks = rows
        .filter((r) => r.wrapperType === 'track')
        .map((t, idx) => ({
          id: `itunes_${t.trackId}`,
          trackId: t.trackId,
          trackNumber: t.trackNumber || idx + 1,
          title: t.trackName,
          artist: t.artistName,
          album: t.collectionName || albumRow.collectionName || '',
          artwork: (t.artworkUrl100 || artwork).replace('100x100bb', '600x600bb'),
          duration: t.trackTimeMillis ? Math.round(t.trackTimeMillis / 1000) : 0,
          previewUrl: t.previewUrl || '',
        }));

      return res.json({
        ok: true,
        id: String(albumRow.collectionId || collectionId),
        title: albumRow.collectionName || name,
        name: albumRow.collectionName || name,
        artist: albumRow.artistName || artist,
        artistId: albumRow.artistId ? String(albumRow.artistId) : '',
        artwork,
        image: artwork,
        releaseDate: albumRow.releaseDate || '',
        genre: albumRow.primaryGenreName || '',
        trackCount: albumRow.trackCount || tracks.length,
        tracks,
      });
    } catch (err) {
      return res.status(502).json({
        ok: false,
        error: 'アルバム情報の取得に失敗しました',
        detail: err?.message || String(err),
        tracks: [],
      });
    }
  });

  // 9. POST /api/music/ai-eq
  app.post('/api/music/ai-eq', async (req, res) => {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const speakerModel = String(body.speakerModel || 'Standard Headphones').slice(0, 120).trim();
    const preference = String(body.preference || body.prompt || body.mood || body.preset || 'Balanced').slice(0, 400).trim();
    const genre = String(body.genre || 'All').slice(0, 80).trim();
    const track = String(body.track || body.title || '').slice(0, 200).trim();
    const artist = String(body.artist || '').slice(0, 200).trim();
    const apiKey = String(process.env.GEMINI_API_KEY || '').trim();

    if (apiKey) {
      try {
        const ai = new GoogleGenAI({
          apiKey,
          httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
        });
        const interaction = await ai.interactions.create({
          model: 'gemini-helium',
          system_instruction:
            'You are an audio mastering engineer. Return a 10-band graphic equalizer preset for frequencies [32, 64, 125, 250, 500, 1000, 2000, 4000, 8000, 16000] Hz. Gains must be numbers between -12 and 12 dB. Respond strictly in JSON.',
          input: `Create an EQ profile for:\nSpeaker/Headphones: ${speakerModel}\nPreference: ${preference}\nGenre: ${genre}\nTrack: ${track || 'Unknown'}\nArtist: ${artist || 'Unknown'}`,
          store: false,
          response_format: {
            type: 'text',
            mime_type: 'application/json',
            schema: {
              type: 'object',
              properties: {
                presetName: { type: 'string' },
                description: { type: 'string' },
                preamp: { type: 'number' },
                gains: {
                  type: 'array',
                  items: { type: 'number' },
                },
              },
              required: ['presetName', 'description', 'preamp', 'gains'],
            },
          },
        });
        const raw = (interaction.output_text || '').trim();
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed?.gains) && parsed.gains.length === 10) {
          const gains = parsed.gains.map((g) => Math.max(-12, Math.min(12, Math.round(Number(g) * 10) / 10 || 0)));
          const preamp = Math.max(-12, Math.min(12, Math.round(Number(parsed.preamp) * 10) / 10 || 0));
          return res.json({
            ok: true,
            configured: true,
            source: 'gemini',
            model: 'gemini-helium',
            speakerModel,
            preference,
            genre,
            presetName: String(parsed.presetName || 'AI Custom EQ'),
            description: String(parsed.description || ''),
            preamp,
            gains,
            bands: EQ_FREQUENCIES.map((freq, i) => ({ freq, gain: gains[i] })),
          });
        }
      } catch {
        // fall through to deterministic preset
      }
    }

    const preset = selectDeterministicEqPreset(`${preference} ${genre} ${speakerModel} ${track} ${artist}`);
    return res.json({
      ok: true,
      configured: Boolean(apiKey),
      source: 'preset',
      model: 'acoustic-preset-engine',
      speakerModel,
      preference,
      genre,
      presetName: preset.name,
      description: apiKey
        ? 'AI生成が利用できなかったため音響プリセットを適用しました。'
        : 'GEMINI_API_KEY が未設定のため音響プリセットを適用しました。',
      preamp: preset.preamp,
      gains: preset.gains,
      bands: EQ_FREQUENCIES.map((freq, i) => ({ freq, gain: preset.gains[i] })),
    });
  });

  // 10. GET /api/music/tidal-health (empty default pool, strict custom proxy verification)
  app.get('/api/music/tidal-health', handleTidalHealthRequest);

  // 11. GET /api/music/download
  app.get('/api/music/download', async (req, res) => {
    const id = String(req.query.id || req.query.videoId || '').trim();
    const idSource = String(req.query.idSource || '').trim();
    const title = String(req.query.title || '').trim();
    const artist = String(req.query.artist || '').trim();
    const duration = Number(req.query.duration || 0);
    const strict = req.query.strict !== '0' && req.query.strict !== 'false';
    const qualityRaw = String(req.query.quality || req.query.br || '320').trim();
    const br = Number(qualityRaw) || 320;
    const customProxies = typeof req.query.proxies === 'string' && req.query.proxies.trim()
      ? req.query.proxies.split(',').map((s) => s.trim()).filter(Boolean)
      : [];
    const direct = req.query.direct === '1' || req.query.direct === 'true' || req.query.stream === '1';

    if (!id && !title) {
      return res.status(400).json({ ok: false, error: 'id or title parameter is required' });
    }

    const info = await resolveVerifiedMusicStream({ id, idSource, title, artist, duration, strict, br, customProxies });
    const streamUrl = info?.ok ? info.url : '';
    if (!streamUrl) {
      return res.status(404).json({
        ok: false,
        officialVerified: false,
        reasonCode: info?.reasonCode || 'official_not_found',
        messageJa: info?.messageJa || '条件に一致する公式フル音源が見つかりませんでした。',
        attemptedSources: info?.attemptedSources || [],
        error: 'Downloadable verified audio stream unavailable',
      });
    }

    const safeFileBase = [artist, title || id]
      .filter(Boolean)
      .join(' - ')
      .replace(/[\\/:*?"<>|\r\n]/g, '_')
      .slice(0, 120) || 'glassium-track';
    const ext = String(info.format || 'mp3').toLowerCase().includes('webm')
      ? 'webm'
      : String(info.format || '').toLowerCase().includes('m4a') || String(info.format || '').toLowerCase().includes('mp4')
        ? 'm4a'
        : 'mp3';
    const filename = `${safeFileBase}.${ext}`;

    if (direct) {
      let safeTarget;
      try {
        safeTarget = await validatePublicTargetUrl(streamUrl);
      } catch (err) {
        return res.status(400).json({ ok: false, error: err?.message || 'Blocked stream URL' });
      }
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 15000);
      const onClose = () => controller.abort();
      req.on('close', onClose);
      try {
        const headers = { 'User-Agent': BROWSER_UA };
        if (streamUrl.includes('126.net') || streamUrl.includes('163.com')) {
          headers.Referer = 'https://music.163.com/';
        }
        if (req.headers.range) headers.Range = String(req.headers.range);
        const { response: upstream } = await fetchWithSafeRedirects(safeTarget, { headers }, controller.signal);
        clearTimeout(timer);
        req.off('close', onClose);
        applyCorsAndFrameHeaders(req, res);
        res.status(upstream.status);
        res.setHeader('Content-Type', upstream.headers.get('content-type') || 'audio/mpeg');
        res.setHeader('Accept-Ranges', upstream.headers.get('accept-ranges') || 'bytes');
        res.setHeader('Content-Disposition', `attachment; filename*=UTF-8''${encodeURIComponent(filename)}`);
        const cr = upstream.headers.get('content-range');
        if (cr) res.setHeader('Content-Range', cr);
        const cl = upstream.headers.get('content-length');
        if (cl) res.setHeader('Content-Length', cl);
        return streamUpstreamBody(upstream, req, res, controller);
      } catch {
        clearTimeout(timer);
        req.off('close', onClose);
        if (!res.headersSent) {
          return res.status(502).json({ ok: false, error: 'Failed to stream audio download' });
        }
        return;
      }
    }

    const origin = getServerOrigin(req);
    const qs = new URLSearchParams({
      ...(id ? { id } : {}),
      ...(idSource ? { idSource } : {}),
      ...(title ? { title } : {}),
      ...(artist ? { artist } : {}),
      ...(duration > 0 ? { duration: String(Math.round(duration)) } : {}),
      strict: strict ? '1' : '0',
      br: String(br),
      direct: '1',
    }).toString();

    return res.json({
      ok: true,
      officialVerified: Boolean(info.officialVerified),
      matchedId: info.matchedId,
      matchedTitle: info.matchedTitle,
      matchedArtist: info.matchedArtist,
      matchedDurationSec: info.matchedDurationSec,
      id,
      title: info.matchedTitle || title || id,
      artist: info.matchedArtist || artist,
      downloadUrl: `${origin}/api/music/download?${qs}`,
      streamUrl,
      filename,
      format: ext,
      bitrate: info.bitrate || `${br} kbps`,
      isPreview: Boolean(info.isPreview),
      source: info.source || 'netease',
      sourceLabel: info.sourceLabel || 'NetEase Direct',
      reasonCode: info.reasonCode,
    });
  });

  // 12. POST /api/genui/generate
  app.post('/api/genui/generate', async (req, res) => {
    const apiKey = String(process.env.GEMINI_API_KEY || '').trim();
    if (!apiKey) {
      // Honest unconfigured response — NEVER fake a 200 reply with an error message
      return res.status(503).json({
        ok: false,
        configured: false,
        error: 'GEMINI_API_KEY is not configured on backend',
        summary: null,
        spec: null,
        model: null,
      });
    }

    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const messages = Array.isArray(body.messages) ? body.messages : [];
    const prompt =
      String(body.prompt || '').trim() ||
      String(messages[messages.length - 1]?.content || '').trim();
    const mode = ['desktop', 'assistant', 'music'].includes(String(body.mode || ''))
      ? String(body.mode)
      : 'desktop';
    const language = body.language === 'en' ? 'en' : 'ja';
    const context = typeof body.context === 'string' ? body.context.trim().slice(0, 800) : '';

    if (!prompt) {
      return res.status(400).json({
        ok: false,
        configured: true,
        error: 'prompt or messages is required',
      });
    }

    const modelName = 'gemini-helium';
    try {
      const ai = new GoogleGenAI({
        apiKey,
        httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
      });

      const catalogHint = body.catalog ? `\nAvailable UI catalog:\n${JSON.stringify(body.catalog).slice(0, 4000)}` : '';
      const ctxHint = context ? `\nContext:\n${context}` : '';
      const interaction = await ai.interactions.create({
        model: modelName,
        system_instruction:
          `You are the GlassiumOS 6 GenUI architect (mode: ${mode}, language: ${language}). Given a user request, output a structured JSON object with "summary" (short plain-language explanation) and "spec" (a declarative UI widget tree with root component type, title, props, and children array).`,
        input: `${prompt.slice(0, 4000)}${ctxHint}${catalogHint}`,
        store: false,
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: {
            type: 'object',
            properties: {
              summary: { type: 'string' },
              spec: {
                type: 'object',
                properties: {
                  type: { type: 'string' },
                  title: { type: 'string' },
                  props: {
                    type: 'object',
                    properties: {
                      subtitle: { type: 'string' },
                      layout: { type: 'string' },
                    },
                  },
                  children: {
                    type: 'array',
                    items: {
                      type: 'object',
                      properties: {
                        type: { type: 'string' },
                        label: { type: 'string' },
                        value: { type: 'string' },
                      },
                      required: ['type'],
                    },
                  },
                },
                required: ['type', 'title'],
              },
            },
            required: ['summary', 'spec'],
          },
        },
      });

      let parsed;
      try {
        parsed = JSON.parse((interaction.output_text || '').trim());
      } catch {
        return res.status(502).json({
          ok: false,
          configured: true,
          error: 'Invalid JSON returned by GenUI model',
          summary: null,
          spec: null,
          model: modelName,
        });
      }
      return res.json({
        ok: true,
        configured: true,
        mode,
        language,
        summary: parsed?.summary || 'UIを生成しました。',
        spec: parsed?.spec || { type: 'card', title: 'Generated UI', children: [] },
        model: modelName,
      });
    } catch {
      return res.status(502).json({
        ok: false,
        configured: true,
        error: 'GenUI generation failed',
        summary: null,
        spec: null,
        model: modelName,
      });
    }
  });
}
