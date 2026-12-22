/**
 * Firebase Admin SDK Token Verification for Glassium Connect (/ws/connect)
 * ----------------------------------------------------------------------------
 * Verifies Firebase ID tokens before allowing a client into an `account_<uid>` room.
 * Starts cleanly with zero crash even when Firebase credentials are not configured;
 * unconfigured or invalid tokens fall back cleanly to `lan_<ipHash>` rooms.
 */

import { initializeApp, cert, getApps, applicationDefault } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';

let authInstance = null;
let initAttempted = false;
let initStatus = 'unconfigured';

function parseServiceAccountJson(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    try {
      const decoded = Buffer.from(trimmed, 'base64').toString('utf8');
      return JSON.parse(decoded);
    } catch {
      return null;
    }
  }
}

function ensureFirebaseAdminAuth() {
  if (initAttempted) return authInstance;
  initAttempted = true;

  try {
    const existingApps = getApps();
    if (existingApps.length > 0) {
      authInstance = getAuth(existingApps[0]);
      initStatus = 'configured';
      return authInstance;
    }

    const saJson = parseServiceAccountJson(process.env.FIREBASE_SERVICE_ACCOUNT_JSON);
    if (saJson && saJson.project_id && saJson.client_email && saJson.private_key) {
      const app = initializeApp({
        credential: cert(saJson),
        projectId: saJson.project_id,
      });
      authInstance = getAuth(app);
      initStatus = 'configured';
      return authInstance;
    }

    const projectId = String(process.env.FIREBASE_PROJECT_ID || '').trim();
    const clientEmail = String(process.env.FIREBASE_CLIENT_EMAIL || '').trim();
    const privateKey = String(process.env.FIREBASE_PRIVATE_KEY || '')
      .replace(/\\n/g, '\n')
      .trim();

    if (projectId && clientEmail && privateKey) {
      const app = initializeApp({
        credential: cert({ projectId, clientEmail, privateKey }),
        projectId,
      });
      authInstance = getAuth(app);
      initStatus = 'configured';
      return authInstance;
    }

    if (process.env.GOOGLE_APPLICATION_CREDENTIALS && projectId) {
      const app = initializeApp({
        credential: applicationDefault(),
        projectId,
      });
      authInstance = getAuth(app);
      initStatus = 'configured';
      return authInstance;
    }

    // Project ID alone allows Firebase Admin verifyIdToken() to verify JWT signatures
    // via Google's public x509 certificates without requiring a private key.
    if (projectId) {
      const app = initializeApp({ projectId });
      authInstance = getAuth(app);
      initStatus = 'configured-project-id';
      return authInstance;
    }

    initStatus = 'unconfigured';
    return null;
  } catch (err) {
    console.warn('[GlassiumOS] Firebase Admin initialization skipped:', err?.message || err);
    initStatus = 'error';
    authInstance = null;
    return null;
  }
}

export function isFirebaseAuthConfigured() {
  ensureFirebaseAdminAuth();
  return Boolean(authInstance);
}

export function getFirebaseAuthStatus() {
  ensureFirebaseAdminAuth();
  return initStatus;
}

/**
 * Verifies a Firebase ID token and returns the authoritative UID.
 * Never trusts self-reported `uid` values from WebSocket clients.
 * @param {string} rawToken
 * @returns {Promise<{ ok: boolean, uid?: string, reason?: string }>}
 */
export async function verifyFirebaseIdToken(rawToken) {
  const token = typeof rawToken === 'string' ? rawToken.replace(/^Bearer\s+/i, '').trim() : '';
  if (!token || token.length < 32 || token.length > 8192) {
    return { ok: false, reason: 'missing_or_malformed_token' };
  }

  const auth = ensureFirebaseAdminAuth();
  if (!auth) {
    return { ok: false, reason: 'firebase_admin_not_configured' };
  }

  try {
    const decoded = await auth.verifyIdToken(token, false);
    if (!decoded || typeof decoded.uid !== 'string' || !decoded.uid.trim()) {
      return { ok: false, reason: 'missing_uid_claim' };
    }
    return { ok: true, uid: decoded.uid.trim() };
  } catch {
    return { ok: false, reason: 'invalid_or_expired_token' };
  }
}
