/**
 * GlassiumOS 6 Music & Lyrics v6 + Monochrome API Proxy Routes
 * ----------------------------------------------------------------------------
 * - GET  /api/lyrics/multi          (lrc.red ISRC/match/search + LyricsPlus v2 + LRCLIB + NetEase)
 * - POST /api/lyrics/enrich         (reading, romaji, translation, timing metadata; safe fallback)
 * - POST /api/music/import-playlist (public Spotify/playlist URL or plain text list parser)
 * - GET  /api/music/pic             (SSRF-guarded cached artwork proxy; 400 when id missing)
 * - GET  /api/music/mv              (iTunes Music Video lookup; backward compatibility)
 * - USE  /monochrome-api            (SSRF-guarded Monochrome-compatible API proxy)
 */

import { GoogleGenAI } from '@google/genai';
import {
  BROWSER_UA,
  MAX_HTML_BYTES,
  applyCorsAndFrameHeaders,
  assertSafeExternalUrl,
  fetchWithSafeRedirects,
  readBoundedText,
  streamUpstreamBody,
} from './security.js';
import { fetchNeteaseSongDetail, searchNeteaseDirect } from './musicEngine.js';

// ============================================================================
// Lyrics Parsing & Normalization Helpers
// ============================================================================
function parseTimeTagToMs(raw) {
  const s = String(raw || '').trim();
  if (!s) return null;
  if (/^\d+(?:\.\d+)?$/.test(s)) {
    return Math.round(Number(s) * 1000);
  }
  const parts = s.split(':').map((p) => Number(p));
  if (parts.some((n) => !Number.isFinite(n))) return null;
  if (parts.length === 3) {
    return Math.round((parts[0] * 3600 + parts[1] * 60 + parts[2]) * 1000);
  }
  if (parts.length === 2) {
    return Math.round((parts[0] * 60 + parts[1]) * 1000);
  }
  return null;
}

function parseLrcText(lrcRaw) {
  const text = String(lrcRaw || '');
  if (!text.trim()) return [];
  const lines = [];
  const tagRegex = /\[(\d{1,2}:\d{2}(?:[.:]\d{1,3})?)\]/g;

  for (const row of text.split(/\r?\n/)) {
    const trimmed = row.trim();
    if (!trimmed) continue;
    const matches = Array.from(trimmed.matchAll(tagRegex));
    if (matches.length === 0) continue;
    const lyricText = trimmed.replace(tagRegex, '').trim();
    if (!lyricText) continue;
    for (const m of matches) {
      const normalized = m[1].replace(/:(\d{2,3})$/, '.$1');
      const timeMs = parseTimeTagToMs(normalized);
      if (timeMs !== null) {
        lines.push({ timeMs, text: lyricText });
      }
    }
  }
  lines.sort((a, b) => a.timeMs - b.timeMs);
  return lines;
}

function decodeXmlEntities(str) {
  return String(str || '')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'");
}

function parseTtmlText(ttmlRaw) {
  const xml = String(ttmlRaw || '');
  if (!xml.includes('<p')) return { lines: [], hasWordTiming: false };
  const lines = [];
  let hasWordTiming = false;
  const pRegex = /<p\b([^>]*)>([\s\S]*?)<\/p>/gi;

  for (const pMatch of xml.matchAll(pRegex)) {
    const attrs = pMatch[1] || '';
    const inner = pMatch[2] || '';
    const beginMatch = attrs.match(/\bbegin=["']([^"']+)["']/i);
    const endMatch = attrs.match(/\bend=["']([^"']+)["']/i);
    const startMs = parseTimeTagToMs(beginMatch?.[1] || '');
    const endMs = parseTimeTagToMs(endMatch?.[1] || '');

    const words = [];
    const spanRegex = /<span\b([^>]*)>([\s\S]*?)<\/span>/gi;
    for (const sMatch of inner.matchAll(spanRegex)) {
      const sAttrs = sMatch[1] || '';
      const sText = decodeXmlEntities(sMatch[2].replace(/<[^>]+>/g, '').trim());
      if (!sText) continue;
      const sb = parseTimeTagToMs(sAttrs.match(/\bbegin=["']([^"']+)["']/i)?.[1] || '');
      const se = parseTimeTagToMs(sAttrs.match(/\bend=["']([^"']+)["']/i)?.[1] || '');
      if (sb !== null) {
        hasWordTiming = true;
        words.push({ timeMs: sb, ...(se !== null ? { endMs: se } : {}), text: sText });
      }
    }

    const plainText = decodeXmlEntities(inner.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim());
    if (!plainText) continue;
    lines.push({
      timeMs: startMs ?? 0,
      ...(endMs !== null ? { endMs } : {}),
      text: plainText,
      ...(words.length > 0 ? { words } : {}),
    });
  }

  return { lines, hasWordTiming };
}

function linesToLrcString(lines) {
  return lines
    .map((l) => {
      const ms = Math.max(0, Math.round(Number(l.timeMs || 0)));
      const min = String(Math.floor(ms / 60000)).padStart(2, '0');
      const sec = String(Math.floor((ms % 60000) / 1000)).padStart(2, '0');
      const cs = String(Math.floor((ms % 1000) / 10)).padStart(2, '0');
      return `[${min}:${sec}.${cs}]${l.text}`;
    })
    .join('\n');
}

function computeSimpleMatchScore(expTitle, expArtist, candTitle, candArtist, expDurSec, candDurSec) {
  let score = 0;
  const norm = (s) => String(s || '').normalize('NFKC').toLowerCase().trim();
  const et = norm(expTitle);
  const ct = norm(candTitle);
  const ea = norm(expArtist);
  const ca = norm(candArtist);

  if (et && ct) {
    if (et === ct) score += 50;
    else if (ct.includes(et) || et.includes(ct)) score += 30;
  }
  if (ea && ca) {
    if (ea === ca) score += 30;
    else if (ca.includes(ea) || ea.includes(ca)) score += 20;
  }
  if (expDurSec > 0 && candDurSec > 0) {
    const diff = Math.abs(expDurSec - candDurSec);
    if (diff <= 4) score += 20;
    else if (diff <= 10) score += 12;
  }
  return Math.min(100, score);
}

// ============================================================================
// Upstream Lyrics Fetchers (Bounded Timeouts, Safe Errors)
// ============================================================================
async function fetchLrcRed({ title, artist, album, isrc, durationSec }) {
  try {
    // 1. Direct ISRC TTML lookup
    if (isrc) {
      const cleanIsrc = String(isrc).replace(/[^A-Za-z0-9]/g, '').toUpperCase();
      if (cleanIsrc.length >= 10) {
        const ttmlRes = await fetch(`https://lrc.red/api/lyrics/${encodeURIComponent(cleanIsrc)}.ttml`, {
          headers: { 'User-Agent': BROWSER_UA, Accept: 'application/xml,text/plain,*/*' },
          signal: AbortSignal.timeout(4500),
        });
        if (ttmlRes.ok) {
          const ttml = await ttmlRes.text();
          const parsed = parseTtmlText(ttml);
          if (parsed.lines.length > 0) {
            return {
              provider: 'lrc-red',
              source: 'lrc.red (ISRC TTML)',
              matchScore: 98,
              type: parsed.hasWordTiming ? 'word' : 'synced',
              synced: linesToLrcString(parsed.lines),
              plain: parsed.lines.map((l) => l.text).join('\n'),
              lines: parsed.lines,
              ttml: ttml.slice(0, 200_000),
            };
          }
        }
      }
    }

    // 2. match.json lookup
    if (title) {
      const matchQs = new URLSearchParams({
        title,
        ...(artist ? { artist } : {}),
        ...(album ? { album } : {}),
        ...(durationSec > 0 ? { duration: String(durationSec) } : {}),
      });
      const mRes = await fetch(`https://lrc.red/api/match.json?${matchQs.toString()}`, {
        headers: { 'User-Agent': BROWSER_UA, Accept: 'application/json' },
        signal: AbortSignal.timeout(4500),
      });
      if (mRes.ok) {
        const mData = await mRes.json().catch(() => null);
        if (mData?.ttml) {
          const parsed = parseTtmlText(mData.ttml);
          if (parsed.lines.length > 0) {
            return {
              provider: 'lrc-red',
              source: 'lrc.red (match.json)',
              matchScore: computeSimpleMatchScore(title, artist, mData.title || title, mData.artist || artist, durationSec, Number(mData.duration || 0)) || 88,
              type: parsed.hasWordTiming ? 'word' : 'synced',
              synced: linesToLrcString(parsed.lines),
              plain: parsed.lines.map((l) => l.text).join('\n'),
              lines: parsed.lines,
            };
          }
        }
        if (mData?.syncedLyrics || mData?.lrc) {
          const rawLrc = mData.syncedLyrics || mData.lrc;
          const lines = parseLrcText(rawLrc);
          if (lines.length > 0) {
            return {
              provider: 'lrc-red',
              source: 'lrc.red (match.json)',
              matchScore: 85,
              type: 'synced',
              synced: rawLrc,
              plain: lines.map((l) => l.text).join('\n'),
              lines,
            };
          }
        }
      }
    }
  } catch {
    // non-fatal
  }
  return null;
}

async function fetchLyricsPlus({ title, artist, album, durationSec }) {
  if (!title) return null;
  const hosts = [
    'https://lyricsplus.prjktla.workers.dev',
    'https://lyricsplus-seven.vercel.app',
  ];
  const qs = new URLSearchParams({
    title,
    ...(artist ? { artist } : {}),
    ...(album ? { album } : {}),
    ...(durationSec > 0 ? { duration: String(durationSec) } : {}),
    source: 'apple,lyricsplus,musixmatch',
  }).toString();

  for (const host of hosts) {
    try {
      const resp = await fetch(`${host}/v2/lyrics/get?${qs}`, {
        headers: { 'User-Agent': BROWSER_UA, Accept: 'application/json' },
        signal: AbortSignal.timeout(4500),
      });
      if (!resp.ok) continue;
      const data = await resp.json().catch(() => null);
      const rawLines = Array.isArray(data?.lyrics) ? data.lyrics : [];
      if (rawLines.length === 0) continue;

      let hasWords = false;
      const lines = rawLines
        .map((row) => {
          const text = String(row.text || '').trim();
          if (!text) return null;
          const timeMs = Math.max(0, Math.round(Number(row.time ?? row.startTimeMs ?? 0)));
          const endMs = Number.isFinite(Number(row.endTimeMs))
            ? Math.round(Number(row.endTimeMs))
            : Number.isFinite(Number(row.duration))
              ? timeMs + Math.round(Number(row.duration))
              : null;
          const words = Array.isArray(row.syllabus)
            ? row.syllabus
                .filter((w) => w && w.text)
                .map((w) => ({
                  timeMs: Math.max(0, Math.round(Number(w.time ?? timeMs))),
                  endMs: Number.isFinite(Number(w.duration)) ? Math.round(Number(w.time ?? timeMs) + Number(w.duration)) : undefined,
                  text: String(w.text),
                }))
            : [];
          if (words.length > 0) hasWords = true;
          return {
            timeMs,
            ...(endMs !== null ? { endMs } : {}),
            text,
            ...(words.length > 0 ? { words } : {}),
          };
        })
        .filter(Boolean);

      if (lines.length > 0) {
        return {
          provider: 'apple',
          source: `LyricsPlus v2 (${data?.metadata?.source || 'apple'})`,
          matchScore: 90,
          type: hasWords ? 'word' : 'synced',
          synced: linesToLrcString(lines),
          plain: lines.map((l) => l.text).join('\n'),
          lines,
        };
      }
    } catch {
      // try next mirror
    }
  }
  return null;
}

async function fetchLrcLib({ title, artist, album, durationSec }) {
  if (!title) return null;
  try {
    const qs = new URLSearchParams({
      track_name: title,
      ...(artist ? { artist_name: artist } : {}),
      ...(album ? { album_name: album } : {}),
      ...(durationSec > 0 ? { duration: String(durationSec) } : {}),
    });
    const resp = await fetch(`https://lrclib.net/api/get?${qs.toString()}`, {
      headers: { 'User-Agent': 'GlassiumOS-Backend/6.0' },
      signal: AbortSignal.timeout(4500),
    });
    if (resp.ok) {
      const data = await resp.json().catch(() => null);
      if (data?.syncedLyrics) {
        const lines = parseLrcText(data.syncedLyrics);
        if (lines.length > 0) {
          return {
            provider: 'lrclib',
            source: 'LRCLIB (Synced)',
            matchScore: computeSimpleMatchScore(title, artist, data.trackName, data.artistName, durationSec, Number(data.duration || 0)),
            type: 'synced',
            synced: data.syncedLyrics,
            plain: data.plainLyrics || lines.map((l) => l.text).join('\n'),
            lines,
          };
        }
      }
      if (data?.plainLyrics) {
        return {
          provider: 'lrclib',
          source: 'LRCLIB (Plain)',
          matchScore: computeSimpleMatchScore(title, artist, data.trackName, data.artistName, durationSec, Number(data.duration || 0)),
          type: 'plain',
          synced: '',
          plain: data.plainLyrics,
          lines: data.plainLyrics.split(/\r?\n/).filter(Boolean).map((text) => ({ timeMs: 0, text })),
        };
      }
    }

    // Fallback search
    const sqs = new URLSearchParams({ q: [title, artist].filter(Boolean).join(' ') });
    const sRes = await fetch(`https://lrclib.net/api/search?${sqs.toString()}`, {
      headers: { 'User-Agent': 'GlassiumOS-Backend/6.0' },
      signal: AbortSignal.timeout(4500),
    });
    if (sRes.ok) {
      const list = await sRes.json().catch(() => []);
      if (Array.isArray(list) && list.length > 0) {
        const best = list
          .map((item) => ({
            item,
            score: computeSimpleMatchScore(title, artist, item.trackName, item.artistName, durationSec, Number(item.duration || 0)),
          }))
          .sort((a, b) => b.score - a.score)[0];
        if (best && best.score >= 50) {
          if (best.item.syncedLyrics) {
            const lines = parseLrcText(best.item.syncedLyrics);
            return {
              provider: 'lrclib',
              source: 'LRCLIB (Search)',
              matchScore: best.score,
              type: 'synced',
              synced: best.item.syncedLyrics,
              plain: best.item.plainLyrics || lines.map((l) => l.text).join('\n'),
              lines,
            };
          }
          if (best.item.plainLyrics) {
            return {
              provider: 'lrclib',
              source: 'LRCLIB (Search Plain)',
              matchScore: best.score,
              type: 'plain',
              synced: '',
              plain: best.item.plainLyrics,
              lines: best.item.plainLyrics.split(/\r?\n/).filter(Boolean).map((text) => ({ timeMs: 0, text })),
            };
          }
        }
      }
    }
  } catch {
    // non-fatal
  }
  return null;
}

async function fetchNeteaseLyrics({ title, artist, durationSec }) {
  if (!title) return null;
  try {
    const songs = await searchNeteaseDirect([title, artist].filter(Boolean).join(' '), 5);
    if (!songs.length) return null;
    const best = songs
      .map((s) => ({
        s,
        score: computeSimpleMatchScore(
          title,
          artist,
          s.name,
          Array.isArray(s.ar) ? s.ar.map((a) => a.name).join(', ') : '',
          durationSec,
          s.dt ? Math.round(s.dt / 1000) : 0
        ),
      }))
      .sort((a, b) => b.score - a.score)[0];
    if (!best || best.score < 50) return null;

    const lRes = await fetch(
      `https://music.163.com/api/song/lyric?id=${encodeURIComponent(String(best.s.id))}&lv=1&kv=1&tv=-1`,
      {
        headers: { 'User-Agent': BROWSER_UA, Referer: 'https://music.163.com/' },
        signal: AbortSignal.timeout(4500),
      }
    );
    if (!lRes.ok) return null;
    const lData = await lRes.json().catch(() => null);
    const lrc = String(lData?.lrc?.lyric || '');
    if (!lrc.trim()) return null;
    const lines = parseLrcText(lrc);
    return {
      provider: 'netease',
      source: 'NetEase LRC',
      matchScore: best.score,
      type: lines.length > 0 ? 'synced' : 'plain',
      synced: lines.length > 0 ? lrc : '',
      plain: lines.length > 0 ? lines.map((l) => l.text).join('\n') : lrc,
      lines: lines.length > 0 ? lines : lrc.split(/\r?\n/).filter(Boolean).map((text) => ({ timeMs: 0, text })),
      tlyric: String(lData?.tlyric?.lyric || ''),
    };
  } catch {
    return null;
  }
}

// ============================================================================
// Artwork Cache for /api/music/pic (Bounded, 30m TTL)
// ============================================================================
const PIC_CACHE_MAX = 200;
const PIC_CACHE_TTL_MS = 30 * 60 * 1000;
/** @type {Map<string, { url: string, at: number }>} */
const picUrlCache = new Map();

function getCachedPicUrl(key) {
  const hit = picUrlCache.get(key);
  if (!hit) return '';
  if (Date.now() - hit.at > PIC_CACHE_TTL_MS) {
    picUrlCache.delete(key);
    return '';
  }
  return hit.url;
}

function setCachedPicUrl(key, url) {
  if (!url) return;
  if (picUrlCache.size >= PIC_CACHE_MAX) {
    const oldest = picUrlCache.keys().next().value;
    if (oldest) picUrlCache.delete(oldest);
  }
  picUrlCache.set(key, { url, at: Date.now() });
}

// ============================================================================
// Playlist Text Parser Helper
// ============================================================================
function parsePlaylistText(rawText) {
  const tracks = [];
  const lines = String(rawText || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean).slice(0, 200);
  for (const raw of lines) {
    // Strip leading numbering like "1. " or "01) "
    const cleaned = raw.replace(/^\d+[.)\]]\s*/, '').trim();
    if (!cleaned || /^https?:\/\//i.test(cleaned)) continue;
    const sepMatch = cleaned.match(/^(.+?)\s+(?:[-–—|\/])\s+(.+)$/);
    if (sepMatch) {
      tracks.push({ artist: sepMatch[1].trim(), title: sepMatch[2].trim() });
    } else {
      tracks.push({ title: cleaned, artist: '' });
    }
  }
  return tracks;
}

// ============================================================================
// Register v6 Music, Lyrics & Monochrome Proxy Routes
// ============================================================================
export function registerMusicV6Routes(app) {
  // 1. GET /api/lyrics/multi
  app.get('/api/lyrics/multi', async (req, res) => {
    const title = String(req.query.title || '').trim().slice(0, 200);
    const artist = String(req.query.artist || '').trim().slice(0, 200);
    const album = String(req.query.album || '').trim().slice(0, 200);
    const isrc = String(req.query.isrc || '').trim().slice(0, 40);
    const durationRaw = Number(req.query.duration || 0);
    const durationMsRaw = Number(req.query.durationMs || 0);
    const durationSec = durationRaw > 0
      ? Math.round(durationRaw)
      : durationMsRaw > 0
        ? Math.round(durationMsRaw / 1000)
        : 0;
    const provider = String(req.query.provider || 'auto').trim().toLowerCase();
    const providersRaw = String(req.query.providers || 'lrc-red,apple').trim().toLowerCase();

    if (!title && !isrc) {
      return res.status(400).json({
        ok: false,
        error: 'title or isrc parameter is required',
      });
    }

    const requestedList = provider !== 'auto'
      ? [provider]
      : Array.from(
          new Set([
            ...providersRaw.split(',').map((s) => s.trim()).filter(Boolean),
            'lrclib',
            'netease',
          ])
        );

    const attempts = [];
    const args = { title, artist, album, isrc, durationSec };
    const fetchers = {
      'lrc-red': fetchLrcRed,
      'lrc.red': fetchLrcRed,
      apple: fetchLyricsPlus,
      lyricsplus: fetchLyricsPlus,
      lrclib: fetchLrcLib,
      netease: fetchNeteaseLyrics,
    };

    const tasks = requestedList
      .filter((name) => typeof fetchers[name] === 'function')
      .map(async (name) => {
        attempts.push(name);
        const result = await fetchers[name](args);
        return result;
      });

    const results = (await Promise.all(tasks)).filter(Boolean);
    if (results.length === 0) {
      return res.json({
        ok: false,
        source: null,
        provider: null,
        matchScore: 0,
        type: 'none',
        synced: '',
        plain: '',
        lines: [],
        attempts,
        messageJa: '一致する同期歌詞が見つかりませんでした。',
      });
    }

    // Prefer word-by-word > synced > plain, then highest matchScore
    const typeRank = { word: 3, synced: 2, plain: 1 };
    results.sort((a, b) => {
      const dr = (typeRank[b.type] || 0) - (typeRank[a.type] || 0);
      if (dr !== 0) return dr;
      return (b.matchScore || 0) - (a.matchScore || 0);
    });

    const best = results[0];
    return res.json({
      ok: true,
      ...best,
      attempts,
      candidatesCount: results.length,
    });
  });

  // 2. POST /api/lyrics/enrich
  app.post('/api/lyrics/enrich', async (req, res) => {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const rawLines = Array.isArray(body.lines) ? body.lines.slice(0, 120) : [];
    const targetLang = body.targetLang === 'en' ? 'en' : 'ja';
    const trackTitle = String(body.trackTitle || '').trim().slice(0, 160);
    const artist = String(body.artist || '').trim().slice(0, 160);

    if (rawLines.length === 0) {
      return res.status(400).json({ ok: false, error: 'lines array is required' });
    }

    const normalizedLines = rawLines.map((row, idx) => {
      if (typeof row === 'string') {
        return { index: idx, timeMs: 0, text: row.trim().slice(0, 300) };
      }
      return {
        index: idx,
        timeMs: Number.isFinite(Number(row?.timeMs)) ? Math.max(0, Math.round(Number(row.timeMs))) : 0,
        ...(Number.isFinite(Number(row?.endMs)) ? { endMs: Math.round(Number(row.endMs)) } : {}),
        text: String(row?.text || '').trim().slice(0, 300),
      };
    });

    const apiKey = String(process.env.GEMINI_API_KEY || '').trim();
    if (apiKey) {
      try {
        const ai = new GoogleGenAI({
          apiKey,
          httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
        });
        const compactInput = normalizedLines.map((l) => l.text);
        const langLabel = targetLang === 'en' ? 'English' : 'Japanese';
        const interaction = await ai.interactions.create({
          model: 'gemini-helium',
          system_instruction: `You are a multilingual lyric annotator. For each input lyric line, provide "reading" (phonetic kana/pronunciation if applicable, else empty string), "romaji" (romanized pronunciation if non-Latin, else empty string), and "translation" (natural ${langLabel} translation). Preserve exact array length and order.`,
          input: JSON.stringify({ trackTitle, artist, targetLang, lines: compactInput }),
          store: false,
          response_format: {
            type: 'text',
            mime_type: 'application/json',
            schema: {
              type: 'object',
              properties: {
                items: {
                  type: 'array',
                  items: {
                    type: 'object',
                    properties: {
                      reading: { type: 'string' },
                      romaji: { type: 'string' },
                      translation: { type: 'string' },
                    },
                    required: ['reading', 'romaji', 'translation'],
                  },
                },
              },
              required: ['items'],
            },
          },
        });
        const parsed = JSON.parse((interaction.output_text || '').trim());
        if (Array.isArray(parsed?.items) && parsed.items.length === normalizedLines.length) {
          return res.json({
            ok: true,
            configured: true,
            source: 'gemini',
            model: 'gemini-helium',
            targetLang,
            lines: normalizedLines.map((base, i) => ({
              ...base,
              reading: String(parsed.items[i]?.reading || ''),
              romaji: String(parsed.items[i]?.romaji || ''),
              translation: String(parsed.items[i]?.translation || base.text),
            })),
          });
        }
      } catch {
        // Safe fallback below
      }
    }

    return res.json({
      ok: true,
      configured: Boolean(apiKey),
      source: 'fallback',
      model: null,
      targetLang,
      notice: apiKey
        ? '歌詞補完APIが一時的に利用できなかったため元の歌詞行を返しました。'
        : 'GEMINI_API_KEY が未設定のためタイミングメタデータのみ付与して返しました。',
      lines: normalizedLines.map((base) => ({
        ...base,
        reading: '',
        romaji: '',
        translation: '',
      })),
    });
  });

  // 3. POST /api/music/import-playlist
  app.post('/api/music/import-playlist', async (req, res) => {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const source = String(body.source || 'spotify').trim().toLowerCase().slice(0, 32);
    const input = String(body.input || '').trim().slice(0, 20_000);
    const fallbackName = String(body.name || 'Imported Playlist').trim().slice(0, 120);

    if (!input) {
      return res.status(400).json({ ok: false, error: 'input (URL or track text) is required' });
    }

    const warnings = [];
    let playlistName = fallbackName;
    let tracks = [];

    if (/^https?:\/\//i.test(input) && input.split(/\r?\n/).length === 1) {
      let targetUrl;
      try {
        targetUrl = await assertSafeExternalUrl(input);
      } catch (err) {
        return res.status(400).json({ ok: false, error: 'Invalid or blocked playlist URL' });
      }

      // Normalize Spotify playlist URL to embed URL for lightweight metadata parsing
      let fetchUrl = targetUrl;
      const spotifyMatch = targetUrl.href.match(/open\.spotify\.com\/(?:intl-[a-z-]+\/)?playlist\/([a-zA-Z0-9]+)/i);
      if (spotifyMatch) {
        fetchUrl = await assertSafeExternalUrl(`https://open.spotify.com/embed/playlist/${spotifyMatch[1]}`);
      }

      try {
        const { response: upstream } = await fetchWithSafeRedirects(
          fetchUrl,
          { headers: { 'User-Agent': BROWSER_UA, Accept: 'text/html,application/json,*/*' } },
          AbortSignal.timeout(8000)
        );
        if (!upstream.ok) {
          warnings.push(`Playlist page returned HTTP ${upstream.status}`);
        } else {
          const html = await readBoundedText(upstream.body, MAX_HTML_BYTES);
          const nextDataMatch = html.match(/<script id="__NEXT_DATA__"[^>]*>([\s\S]*?)<\/script>/i);
          if (nextDataMatch?.[1]) {
            try {
              const nextData = JSON.parse(nextDataMatch[1]);
              const entity = nextData?.props?.pageProps?.state?.data?.entity;
              if (entity?.name) playlistName = String(entity.name).slice(0, 120);
              const list = Array.isArray(entity?.trackList) ? entity.trackList : [];
              for (const item of list.slice(0, 200)) {
                if (!item?.title) continue;
                tracks.push({
                  title: String(item.title).trim(),
                  artist: String(item.subtitle || '').replace(/\u00a0/g, ' ').trim(),
                  ...(item.duration ? { duration: Math.round(Number(item.duration) / 1000) } : {}),
                });
              }
            } catch {
              warnings.push('Failed to parse structured playlist data');
            }
          }
          if (tracks.length === 0) {
            const titleMatch = html.match(/<title[^>]*>([^<]+)<\/title>/i);
            if (titleMatch?.[1]) {
              playlistName = decodeXmlEntities(titleMatch[1].replace(/\s*[-|]\s*(Spotify|YouTube).*$/i, '').trim()) || fallbackName;
            }
            warnings.push('Could not extract tracks from remote page; paste track lines ("Artist - Title") for direct import.');
          }
        }
      } catch {
        warnings.push('Failed to reach playlist URL');
      }
    } else {
      tracks = parsePlaylistText(input);
      if (tracks.length === 0) {
        warnings.push('No valid track lines detected.');
      }
    }

    return res.json({
      ok: true,
      name: playlistName,
      source,
      tracks,
      count: tracks.length,
      ...(warnings.length > 0 ? { warnings } : {}),
    });
  });

  // 4. GET /api/music/pic
  app.get('/api/music/pic', async (req, res) => {
    const rawId = String(req.query.id || '').trim();
    if (!rawId) {
      return res.status(400).json({ ok: false, error: 'id parameter is required' });
    }

    let imgUrl = getCachedPicUrl(rawId);

    if (!imgUrl) {
      if (/^https?:\/\//i.test(rawId)) {
        imgUrl = rawId;
      } else if (/^(?:itunes_|mono-itunes-)(\d+)$/i.test(rawId)) {
        const trackId = rawId.replace(/^(?:itunes_|mono-itunes-)/i, '');
        try {
          const r = await fetch(`https://itunes.apple.com/lookup?id=${encodeURIComponent(trackId)}&country=JP`, {
            headers: { 'User-Agent': BROWSER_UA },
            signal: AbortSignal.timeout(5000),
          });
          if (r.ok) {
            const data = await r.json().catch(() => null);
            const art = data?.results?.[0]?.artworkUrl100;
            if (art) imgUrl = art.replace('100x100bb', '600x600bb');
          }
        } catch {
          // ignore
        }
      } else {
        const numericId = rawId.replace(/^(?:mono-gd-|netease_)/i, '').replace(/\D/g, '');
        if (numericId) {
          const detail = await fetchNeteaseSongDetail(numericId);
          if (detail?.artworkUrl) imgUrl = detail.artworkUrl;
        }
      }
      if (imgUrl) setCachedPicUrl(rawId, imgUrl);
    }

    if (!imgUrl) {
      return res.status(404).json({ ok: false, error: 'Artwork not found' });
    }

    let safeTarget;
    try {
      safeTarget = await assertSafeExternalUrl(imgUrl);
    } catch {
      return res.status(400).json({ ok: false, error: 'Blocked artwork URL' });
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    const onClose = () => controller.abort();
    req.on('close', onClose);
    try {
      const { response: upstream } = await fetchWithSafeRedirects(
        safeTarget,
        { headers: { 'User-Agent': BROWSER_UA, Referer: `${safeTarget.origin}/` } },
        controller.signal
      );
      clearTimeout(timer);
      req.off('close', onClose);
      if (!upstream.ok) {
        await upstream.body?.cancel().catch(() => {});
        return res.status(404).json({ ok: false, error: 'Upstream artwork unavailable' });
      }
      const ct = upstream.headers.get('content-type') || '';
      if (!ct.toLowerCase().startsWith('image/')) {
        await upstream.body?.cancel().catch(() => {});
        return res.status(415).json({ ok: false, error: 'Upstream response is not an image' });
      }
      applyCorsAndFrameHeaders(req, res);
      res.setHeader('Content-Type', ct);
      res.setHeader('Cache-Control', 'public, max-age=3600');
      streamUpstreamBody(upstream, req, res, controller);
    } catch {
      clearTimeout(timer);
      req.off('close', onClose);
      if (!res.headersSent) {
        return res.status(502).json({ ok: false, error: 'Failed to load artwork' });
      }
    }
  });

  // 5. GET /api/music/mv (Backward compatibility music video lookup)
  app.get('/api/music/mv', async (req, res) => {
    const q = String(req.query.q || `${req.query.title || ''} ${req.query.artist || ''}`).trim();
    if (!q) {
      return res.status(400).json({ ok: false, error: 'q or title parameter is required', videos: [] });
    }
    try {
      const r = await fetch(
        `https://itunes.apple.com/search?term=${encodeURIComponent(q)}&entity=musicVideo&country=JP&limit=8`,
        { headers: { 'User-Agent': BROWSER_UA }, signal: AbortSignal.timeout(5500) }
      );
      if (!r.ok) {
        return res.status(502).json({ ok: false, error: 'Music video lookup failed', videos: [] });
      }
      const data = await r.json().catch(() => ({ results: [] }));
      const videos = (data?.results || []).map((v) => ({
        id: String(v.trackId),
        title: v.trackName || '',
        artist: v.artistName || '',
        artworkUrl: v.artworkUrl100 ? v.artworkUrl100.replace('100x100bb', '600x600bb') : '',
        previewUrl: v.previewUrl || '',
        duration: v.trackTimeMillis ? Math.round(v.trackTimeMillis / 1000) : 0,
        releaseDate: v.releaseDate || '',
        source: 'itunes-mv',
      }));
      return res.json({ ok: videos.length > 0, videos });
    } catch {
      return res.status(502).json({ ok: false, error: 'Music video service unavailable', videos: [] });
    }
  });

  // 6. USE /monochrome-api (SSRF-guarded Monochrome-compatible API proxy)
  app.use('/monochrome-api', async (req, res) => {
    applyCorsAndFrameHeaders(req, res);
    if (req.method === 'OPTIONS') {
      return res.sendStatus(204);
    }

    const customNode =
      String(req.query.node || req.headers['x-monochrome-node'] || '').trim() ||
      String(process.env.MONOCHROME_API_URL || '').trim();

    if (!customNode) {
      return res.status(503).json({
        ok: false,
        configured: false,
        reasonCode: 'monochrome_node_unconfigured',
        error: 'No Monochrome API upstream node configured (set MONOCHROME_API_URL or ?node=).',
      });
    }

    let safeBase;
    try {
      safeBase = await assertSafeExternalUrl(customNode);
    } catch {
      return res.status(400).json({ ok: false, error: 'Invalid or blocked Monochrome node URL' });
    }

    // Build forwarded path + query (strip node parameter)
    const subPath = req.path || '/';
    const forwardQs = new URLSearchParams();
    for (const [k, v] of Object.entries(req.query || {})) {
      if (k === 'node') continue;
      if (Array.isArray(v)) v.forEach((item) => forwardQs.append(k, String(item)));
      else forwardQs.set(k, String(v));
    }
    const qsStr = forwardQs.toString();
    const targetHref = `${safeBase.origin}${subPath.startsWith('/') ? subPath : `/${subPath}`}${qsStr ? `?${qsStr}` : ''}`;

    let safeTarget;
    try {
      safeTarget = await assertSafeExternalUrl(targetHref);
    } catch {
      return res.status(400).json({ ok: false, error: 'Blocked target URL' });
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    const onClose = () => controller.abort();
    req.on('close', onClose);
    try {
      const forwardHeaders = {
        'User-Agent': BROWSER_UA,
        Accept: req.headers.accept || 'application/json,*/*',
      };
      if (req.headers.range) forwardHeaders.Range = String(req.headers.range);

      let bodyToSend;
      if (req.method !== 'GET' && req.method !== 'HEAD' && req.body && Object.keys(req.body).length > 0) {
        bodyToSend = JSON.stringify(req.body);
        forwardHeaders['Content-Type'] = 'application/json';
      }

      const { response: upstream } = await fetchWithSafeRedirects(
        safeTarget,
        { method: req.method, headers: forwardHeaders, body: bodyToSend },
        controller.signal
      );
      clearTimeout(timer);
      req.off('close', onClose);

      res.status(upstream.status);
      res.setHeader('Content-Type', upstream.headers.get('content-type') || 'application/json; charset=utf-8');
      const cl = upstream.headers.get('content-length');
      const cr = upstream.headers.get('content-range');
      const ar = upstream.headers.get('accept-ranges');
      if (cl) res.setHeader('Content-Length', cl);
      if (cr) res.setHeader('Content-Range', cr);
      if (ar) res.setHeader('Accept-Ranges', ar);
      if (req.method === 'HEAD') {
        await upstream.body?.cancel().catch(() => {});
        return res.end();
      }
      return streamUpstreamBody(upstream, req, res, controller);
    } catch {
      clearTimeout(timer);
      req.off('close', onClose);
      if (!res.headersSent) {
        return res.status(502).json({ ok: false, error: 'Monochrome upstream request failed' });
      }
    }
  });
}
