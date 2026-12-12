// ============================================================
// STONE — API SERVER
// ============================================================
//
// Variables d'environnement
//   Obligatoires : SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY
//   Production   : NODE_ENV=production, APP_URL, OAUTH_REDIRECT_URL,
//                  OAUTH_STATE_SECRET (32+ caractères aléatoires)
//   Obligatoire en production : TOKEN_ENCRYPTION_KEY (32+ caractères aléatoires) →
//                  chiffre les tokens OAuth avant leur stockage.
//                  Dropbox / Google Drive / Google Photos / Instagram en base
//                  (AES-256-GCM). Les anciens tokens en clair restent lisibles.
//   Mot de passe oublié :
//                  PASSWORD_RESET_REDIRECT_URL (optionnel, défaut :
//                  ${APP_URL}/#/reset-password).
//   Photos TikTok: URL publique de CE serveur :
//                  PUBLIC_API_URL → VITE_API_BASE_URL → RAILWAY_PUBLIC_DOMAIN
//                  → RENDER_EXTERNAL_URL
//   TikTok       : TIKTOK_AUDITED=1 une fois l'app auditée par TikTok.
//   Pinterest    : PINTEREST_APP_ID, PINTEREST_APP_SECRET.
//   YouTube      : YOUTUBE_CLIENT_ID, YOUTUBE_CLIENT_SECRET.
//   Google Drive : GOOGLE_DRIVE_CLIENT_ID, GOOGLE_DRIVE_CLIENT_SECRET
//                  (fallback sur les identifiants YouTube si absents).
//   Google Photos: GOOGLE_PHOTOS_CLIENT_ID, GOOGLE_PHOTOS_CLIENT_SECRET
//                  (fallback sur Google Drive / YouTube si absents).
//                  GOOGLE_PHOTOS_REDIRECT_URI
//                  (défaut : ${APP_URL}/googlephotos/callback).
//   Canva        : CANVA_CLIENT_ID, CANVA_CLIENT_SECRET.
//   Dropbox      : DROPBOX_APP_KEY, DROPBOX_APP_SECRET.
//   Threads      : THREADS_APP_ID, THREADS_APP_SECRET, THREADS_REDIRECT_URI, THREADS_SCOPES.
//   Instagram    : META_APP_ID, META_APP_SECRET, META_IG_CONFIG_ID
//                  INSTAGRAM_REDIRECT_URI (défaut : ${PUBLIC_API_URL}/api/instagram/callback)
//   Stripe       : STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET, STRIPE_PRICE_*
//   MFA (2FA)    : TOUT passe par le backend :
//                    - RECOVERY_CODE_PEPPER (32+ caractères aléatoires)
//                    - MFA_VERIFIED_SESSION_TTL_MINUTES (défaut : 15)
//                    - WEBAUTHN_RP_ID, WEBAUTHN_RP_NAME, WEBAUTHN_ORIGIN
//                      (défauts : stone-prod.vercel.app / Stone /
//                      https://stone-prod.vercel.app)
//                    - le frontend n'embarque PAS @supabase/supabase-js
//                    - le backend proxifie /auth/v1/factors* de Supabase Auth
//                    - ⚠️ Supabase Auth n'expose PAS `GET /auth/v1/factors` :
//                      la liste des facteurs est lue dans `user.factors`
//                    - après un verify, Supabase renvoie une session AAL2
//                      que le backend transmet au frontend pour qu'il la
//                      stocke (remplace la session AAL1)
//                    - les opérations sensibles exigent AAL2 via requireAal2()
//                    - un code de secours valide vérifie le session_id du JWT
//                      pendant la fenêtre configurée
//   Tags         : MAX_TAGS_PER_USER (défaut : 100)
//   Groups       : MAX_GROUPS_PER_USER (défaut : 50)
//   Saved replies: MAX_SAVED_REPLIES_PER_USER (défaut : 100)
// ============================================================
import { fileURLToPath } from "node:url";
import path from "node:path";
import { createServer } from "node:http";
import crypto from "node:crypto";
import { AsyncLocalStorage } from "node:async_hooks";
import fs from "node:fs";
import { createClient } from "@supabase/supabase-js";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import busboy from "busboy";
import Stripe from "stripe";

// ============================================================
// CHEMIN DU DOSSIER SERVER
// ============================================================
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const envPath = path.join(__dirname, ".env");

// ============================================================
// CHARGEMENT DU .env (robuste)
// ============================================================
function loadEnvFile(filePath) {
  if (!fs.existsSync(filePath)) return;
  try {
    const lines = fs.readFileSync(filePath, "utf-8").split(/\r?\n/);
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const idx = trimmed.indexOf("=");
      if (idx === -1) continue;
      const key = trimmed.slice(0, idx).trim();
      let value = trimmed.slice(idx + 1).trim();
      value = value.replace(/^(['"])(.*)\1$/, "$2");
      if (key && !(key in process.env)) {
        process.env[key] = value;
      }
    }
  } catch (error) {
    console.error(`Erreur lors du chargement de ${filePath}:`, error.message);
  }
}
loadEnvFile(envPath);

function env(name) {
  const value = process.env[name];
  return typeof value === "string" ? value.trim() : undefined;
}

const IS_PRODUCTION = env("NODE_ENV") === "production";

// Request-local workspace scope, including OAuth callbacks.
const workspaceRequestContext = new AsyncLocalStorage();


// ============================================================
// UTILITAIRES GÉNÉRIQUES
// ============================================================
class HttpError extends Error {
  constructor(status, message, code, headers, retryAfter) {
    super(message);
    this.name = "HttpError";
    this.status = status;
    this.code = code;
    this.headers = headers;
    this.retryAfter = retryAfter;
  }
}

const sha256 = (value) =>
  crypto.createHash("sha256").update(String(value)).digest("hex");
const normalizeEmail = (value) => String(value ?? "").trim().toLowerCase();
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const toBool = (v) => v === true || v === "true" || v === "1";
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const inflight = new Map();
function withLock(key, fn) {
  const existing = inflight.get(key);
  if (existing) return existing;
  const promise = Promise.resolve()
    .then(fn)
    .finally(() => inflight.delete(key));
  inflight.set(key, promise);
  return promise;
}

const serialChains = new Map();
function runSerial(key, fn) {
  const previous = serialChains.get(key) || Promise.resolve();
  const result = previous.catch(() => {}).then(fn);
  const tail = result.catch(() => {});
  serialChains.set(key, tail);
  tail.then(() => {
    if (serialChains.get(key) === tail) serialChains.delete(key);
  });
  return result;
}

function createSeenCache(maxEntries, ttlMs) {
  const entries = new Map();
  return {
    has(key) {
      const expires = entries.get(key);
      if (!expires) return false;
      if (expires <= Date.now()) {
        entries.delete(key);
        return false;
      }
      return true;
    },
    add(key) {
      if (entries.size >= maxEntries) {
        entries.delete(entries.keys().next().value);
      }
      entries.set(key, Date.now() + ttlMs);
    },
  };
}

const callbackCache = new Map();
const CALLBACK_TTL_MS = 60_000;
function dedupeCallback(key, fn) {
  const cached = callbackCache.get(key);
  if (cached && cached.expires > Date.now()) return cached.promise;
  const promise = fn();
  callbackCache.set(key, { promise, expires: Date.now() + CALLBACK_TTL_MS });
  // On garde aussi les échecs en cache : un code OAuth ne sert qu'une fois,
  // donc rejouer le même callback (double chargement, retry d'un proxy…)
  // échouerait forcément avec « code déjà utilisé » et masquerait la vraie
  // erreur du premier passage.
  promise.catch(() => {});
  return promise;
}
setInterval(() => {
  const now = Date.now();
  for (const [key, entry] of callbackCache) {
    if (entry.expires <= now) callbackCache.delete(key);
  }
}, 60_000).unref?.();

async function fetchJson(resource, options = {}, timeoutMs = 15_000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(resource, {
      ...options,
      signal: controller.signal,
    });
    const data = await response.json().catch(() => ({}));
    return { response, data };
  } catch (error) {
    if (error?.name === "AbortError") {
      throw new HttpError(504, "Upstream service timed out", "UPSTREAM_TIMEOUT");
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

function upstreamError(name, error) {
  if (error instanceof HttpError) return error;
  console.error(`[upstream:${name}]`, error?.message || error);
  return new HttpError(502, `${name} is unreachable`, "UPSTREAM_UNREACHABLE");
}

function upstreamStatus(status) {
  if (status === 429) return 429;
  return status >= 500 ? 502 : 400;
}

const reconnectError = (name, code) =>
  new HttpError(409, `${name} session expired, please reconnect`, code);

function dbError(context, error) {
  console.error(`[db] ${context}:`, error?.message || error);
  return new HttpError(500, "Database error", "DB_ERROR");
}

// ============================================================
// DÉTECTION DES OBJETS POSTGRES ABSENTS (migration manquante)
// ============================================================
function isSchemaCacheMissingError(error) {
  const msg = String(error?.message || "");
  return (
    /could not find the (table|function)/i.test(msg) ||
    /in the schema cache/i.test(msg)
  );
}

// ============================================================
// CONFIGURATION
// ============================================================
const PORT = Number(env("PORT") || (IS_PRODUCTION ? 10000 : 3002));
const SUPABASE_URL = env("SUPABASE_URL");
const SUPABASE_ANON_KEY = env("SUPABASE_ANON_KEY");
const SUPABASE_SERVICE_ROLE_KEY = env("SUPABASE_SERVICE_ROLE_KEY");
const RECOVERY_CODE_PEPPER = env("RECOVERY_CODE_PEPPER");

const WEBAUTHN_RP_ID = env("WEBAUTHN_RP_ID") || "stone-prod.vercel.app";
const WEBAUTHN_RP_NAME = env("WEBAUTHN_RP_NAME") || "Stone";
const WEBAUTHN_ORIGIN = (
  env("WEBAUTHN_ORIGIN") || "https://stone-prod.vercel.app"
).replace(/\/+$/, "");

const MFA_VERIFIED_SESSION_TTL_MINUTES = Number(
  env("MFA_VERIFIED_SESSION_TTL_MINUTES") || 15
);
if (
  !Number.isSafeInteger(MFA_VERIFIED_SESSION_TTL_MINUTES) ||
  MFA_VERIFIED_SESSION_TTL_MINUTES < 1 ||
  MFA_VERIFIED_SESSION_TTL_MINUTES > 1440
) {
  throw new Error("MFA_VERIFIED_SESSION_TTL_MINUTES must be an integer between 1 and 1440");
}

// Fenêtre pendant laquelle une session vérifiée par passkey / code de secours
// reste autorisée à utiliser l'API (porte MFA globale). Elle est volontairement
// plus longue que le TTL « step-up » (opérations sensibles, 15 min par défaut).
const MFA_GATE_WINDOW_HOURS = Number(env("MFA_GATE_WINDOW_HOURS") || 720);
if (
  !Number.isSafeInteger(MFA_GATE_WINDOW_HOURS) ||
  MFA_GATE_WINDOW_HOURS < 1 ||
  MFA_GATE_WINDOW_HOURS > 8760
) {
  throw new Error("MFA_GATE_WINDOW_HOURS must be an integer between 1 and 8760");
}
const MFA_GATE_WINDOW_MS = MFA_GATE_WINDOW_HOURS * 3_600_000;

const WEBAUTHN_ORIGIN_URL = new URL(WEBAUTHN_ORIGIN);
if (
  !WEBAUTHN_RP_ID ||
  WEBAUTHN_RP_ID.length > 253 ||
  WEBAUTHN_RP_ID.includes("/") ||
  WEBAUTHN_RP_NAME.length === 0 ||
  WEBAUTHN_RP_NAME.length > 64 ||
  WEBAUTHN_ORIGIN_URL.origin !== WEBAUTHN_ORIGIN ||
  WEBAUTHN_ORIGIN_URL.hostname !== WEBAUTHN_RP_ID ||
  (WEBAUTHN_ORIGIN_URL.protocol !== "https:" &&
    !["localhost", "127.0.0.1"].includes(WEBAUTHN_ORIGIN_URL.hostname))
) {
  throw new Error("Invalid WebAuthn RP or origin configuration");
}

const DEFAULT_OAUTH_REDIRECT =
  env("OAUTH_REDIRECT_URL") || "http://localhost:5173/";
const AVATAR_BUCKET = "avatars";
const MAX_AVATAR_SIZE = 2 * 1024 * 1024;

// ============================================================
// CONFIGURATION STRIPE
// ============================================================
const STRIPE_SECRET_KEY = env("STRIPE_SECRET_KEY");
const STRIPE_WEBHOOK_SECRET = env("STRIPE_WEBHOOK_SECRET");
const APP_URL = (env("APP_URL") || "http://localhost:5173").replace(/\/+$/, "");
const PASSWORD_RESET_REDIRECT_URL =
  env("PASSWORD_RESET_REDIRECT_URL") || `${APP_URL}/#/reset-password`;
const RECOVERY_TOKEN_MAX_AGE_SEC = 60 * 60;

const STRIPE_PRICES = {
  starter: {
    monthly: env("STRIPE_PRICE_STARTER_MONTHLY"),
    annual: env("STRIPE_PRICE_STARTER_ANNUAL"),
  },
  pro: {
    monthly: env("STRIPE_PRICE_PRO_MONTHLY"),
    annual: env("STRIPE_PRICE_PRO_ANNUAL"),
  },
  enterprise: {
    monthly: env("STRIPE_PRICE_ENTERPRISE_MONTHLY"),
    annual: env("STRIPE_PRICE_ENTERPRISE_ANNUAL"),
  },
};
const PLAN_NAMES = {
  starter: "Starter",
  pro: "Professional",
  enterprise: "Enterprise",
};
const PRICE_TO_PLAN = new Map();
for (const [planKey, periods] of Object.entries(STRIPE_PRICES)) {
  for (const priceId of Object.values(periods)) {
    if (priceId) PRICE_TO_PLAN.set(priceId, planKey);
  }
}
function planDetails(priceId, metadataPlan) {
  let key = priceId ? PRICE_TO_PLAN.get(priceId) : undefined;
  if (!key) {
    const fromMetadata = String(metadataPlan || "").toLowerCase();
    if (Object.hasOwn(PLAN_NAMES, fromMetadata)) key = fromMetadata;
  }
  return {
    plan: key || null,
    plan_key: key || null,
    plan_name: key ? PLAN_NAMES[key] : null,
  };
}

const STRIPE_SUCCESS_URL = `${APP_URL}/#/account?checkout=success&session_id={CHECKOUT_SESSION_ID}`;
const STRIPE_CANCEL_URL = `${APP_URL}/#/pricing?checkout=cancel`;
const STRIPE_PORTAL_RETURN_URL = `${APP_URL}/#/account`;
const stripe = STRIPE_SECRET_KEY
  ? new Stripe(STRIPE_SECRET_KEY, {
      apiVersion: "2024-06-20",
      maxNetworkRetries: 2,
      timeout: 20_000,
    })
  : null;

// ============================================================
// CONFIGURATION TIKTOK
// ============================================================
const TIKTOK_CLIENT_KEY = env("TIKTOK_CLIENT_KEY");
const TIKTOK_CLIENT_SECRET = env("TIKTOK_CLIENT_SECRET");
const TIKTOK_REDIRECT_URI =
  env("TIKTOK_REDIRECT_URI") || `${APP_URL}/tiktok/callback`;
const TIKTOK_SCOPES = "user.info.basic,video.publish,video.upload";
const TIKTOK_API = "https://open.tiktokapis.com";
const MAX_VIDEO_SIZE = 100 * 1024 * 1024;
const TIKTOK_PRIVACY_LEVELS = new Set([
  "PUBLIC_TO_EVERYONE",
  "MUTUAL_FOLLOW_FRIENDS",
  "FOLLOWER_OF_CREATOR",
  "SELF_ONLY",
]);
const TIKTOK_AUDITED = env("TIKTOK_AUDITED") === "1";
const TIKTOK_SANDBOX = !TIKTOK_AUDITED;
const TIKTOK_FORCE_DRAFT = env("TIKTOK_FORCE_DRAFT") === "1";
const tiktokEnabled = Boolean(TIKTOK_CLIENT_KEY && TIKTOK_CLIENT_SECRET);

function tiktokCapabilities() {
  return {
    audited: TIKTOK_AUDITED,
    sandbox: TIKTOK_SANDBOX,
    force_draft: TIKTOK_FORCE_DRAFT,
    can_direct_post: TIKTOK_AUDITED && !TIKTOK_FORCE_DRAFT,
    forced_privacy_level:
      TIKTOK_AUDITED && !TIKTOK_FORCE_DRAFT ? null : "SELF_ONLY",
    photos_mode:
      TIKTOK_AUDITED && !TIKTOK_FORCE_DRAFT ? "direct_or_draft" : "draft_only",
    testers_only_auth: TIKTOK_SANDBOX,
  };
}

const TIKTOK_WEBHOOK_TOLERANCE_SEC = (() => {
  const raw = env("TIKTOK_WEBHOOK_TOLERANCE_SEC");
  const value = raw ? Number(raw) : Number.NaN;
  return Number.isFinite(value) && value >= 0 ? value : 300;
})();

const TIKTOK_VERIFICATION_NAME = (
  env("TIKTOK_VERIFICATION_FILE") ||
  "tiktok-developers-site-verification=mRJN1EDyG6GdEuRBeOe9A5VyNF5FZTlU"
).replace(/\.txt$/i, "");

function resolvePublicApiUrl() {
  const candidates = [
    ["PUBLIC_API_URL", env("PUBLIC_API_URL")],
    ["VITE_API_BASE_URL", env("VITE_API_BASE_URL")],
    [
      "RAILWAY_PUBLIC_DOMAIN",
      env("RAILWAY_PUBLIC_DOMAIN")
        ? `https://${env("RAILWAY_PUBLIC_DOMAIN")}`
        : undefined,
    ],
    ["RENDER_EXTERNAL_URL", env("RENDER_EXTERNAL_URL")],
  ];
  for (const [source, raw] of candidates) {
    if (!raw) continue;
    const value = raw
      .replace(/\/+$/, "")
      .replace(/\/api$/i, "")
      .replace(/\/+$/, "");
    try {
      const parsed = new URL(value);
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
        return { url: value, source };
      }
    } catch {
      // ignore
    }
  }
  return { url: "", source: null };
}

const { url: PUBLIC_API_URL, source: PUBLIC_API_URL_SOURCE } =
  resolvePublicApiUrl();

const TIKTOK_MEDIA_BUCKET = "tiktok-media";
const TIKTOK_MEDIA_TTL_MS = 2 * 60 * 60 * 1000;
const MAX_TIKTOK_PHOTOS = 35;
const MAX_PHOTO_SIZE = 10 * 1024 * 1024;
const MAX_PHOTOS_TOTAL = 80 * 1024 * 1024;

// ============================================================
// ✅ CONFIGURATION POST MEDIA (intégration /api/posts)
// ============================================================
const POST_MEDIA_BUCKET = "post-media";
const MAX_POST_FILES = 60;
const MAX_POST_FILE_SIZE = 100 * 1024 * 1024;
const MAX_POST_UPLOAD_TOTAL =
  (Number.isFinite(Number(env("MAX_POST_UPLOAD_TOTAL_MB"))) && Number(env("MAX_POST_UPLOAD_TOTAL_MB")) > 0
    ? Number(env("MAX_POST_UPLOAD_TOTAL_MB"))
    : 500) *
  1024 *
  1024;
const POSTS_PUBLISH_INTERVAL_MS = 30_000;

function publicApiLooksLikeFrontend() {
  if (!PUBLIC_API_URL) return false;
  try {
    const apiHost = new URL(PUBLIC_API_URL).host;
    const appHost = new URL(APP_URL).host;
    return apiHost === appHost || apiHost.endsWith(".vercel.app");
  } catch {
    return false;
  }
}

function publicApiSourceLabel(source) {
  return source || "URL publique";
}

// ============================================================
// CONFIGURATION PINTEREST
// ============================================================
const PINTEREST_APP_ID = env("PINTEREST_APP_ID");
const PINTEREST_APP_SECRET = env("PINTEREST_APP_SECRET");
const PINTEREST_REDIRECT_URI =
  env("PINTEREST_REDIRECT_URI") || `${APP_URL}/pinterest/callback`;
const PINTEREST_SCOPES =
  env("PINTEREST_SCOPES") ||
  "user_accounts:read,boards:read,boards:write,pins:read,pins:write";
const PINTEREST_PROD_API_BASE = "https://api.pinterest.com/v5";
const PINTEREST_SANDBOX_API_BASE = "https://api-sandbox.pinterest.com/v5";
const trimSlashes = (value) => String(value).trim().replace(/\/+$/, "");
const isSandboxUrl = (value) => /sandbox/i.test(String(value));
const PINTEREST_AUTH_URL =
  env("PINTEREST_AUTH_URL") || "https://www.pinterest.com/oauth/";
const PINTEREST_API_BASE = trimSlashes(
  env("PINTEREST_API_BASE") || PINTEREST_SANDBOX_API_BASE
);
const PINTEREST_ENVIRONMENT = isSandboxUrl(PINTEREST_API_BASE)
  ? "sandbox"
  : "production";
const PINTEREST_OAUTH_BASE = trimSlashes(
  env("PINTEREST_OAUTH_BASE") ||
    (PINTEREST_ENVIRONMENT === "sandbox"
      ? PINTEREST_SANDBOX_API_BASE
      : PINTEREST_PROD_API_BASE)
);
const pinterestEnabled = Boolean(PINTEREST_APP_ID && PINTEREST_APP_SECRET);

const pinterestConfigError = (() => {
  for (const [label, value] of [
    ["PINTEREST_API_BASE", PINTEREST_API_BASE],
    ["PINTEREST_OAUTH_BASE", PINTEREST_OAUTH_BASE],
    ["PINTEREST_AUTH_URL", PINTEREST_AUTH_URL],
  ]) {
    try {
      const parsed = new URL(value);
      if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
        return `${label} invalide`;
      }
    } catch {
      return `${label} invalide`;
    }
  }
  if (isSandboxUrl(PINTEREST_OAUTH_BASE) !== isSandboxUrl(PINTEREST_API_BASE)) {
    return "PINTEREST_API_BASE et PINTEREST_OAUTH_BASE ne sont pas du même environnement (sandbox / production)";
  }
  return null;
})();
const pinterestUsable = pinterestEnabled && !pinterestConfigError;

// ============================================================
// CONFIGURATION YOUTUBE
// ============================================================
const YOUTUBE_CLIENT_ID = env("YOUTUBE_CLIENT_ID");
const YOUTUBE_CLIENT_SECRET = env("YOUTUBE_CLIENT_SECRET");
const YOUTUBE_REDIRECT_URI =
  env("YOUTUBE_REDIRECT_URI") || `${APP_URL}/youtube/callback`;
const YOUTUBE_SCOPES = (
  env("YOUTUBE_SCOPES") ||
  "https://www.googleapis.com/auth/youtube.readonly https://www.googleapis.com/auth/youtube.upload https://www.googleapis.com/auth/youtube.force-ssl https://www.googleapis.com/auth/yt-analytics.readonly"
)
  .split(/[\s,]+/)
  .filter(Boolean)
  .join(" ");
const GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
const GOOGLE_REVOKE_URL = "https://oauth2.googleapis.com/revoke";
const YOUTUBE_API_BASE = "https://www.googleapis.com/youtube/v3";
const YOUTUBE_ANALYTICS_API = "https://youtubeanalytics.googleapis.com/v2/reports";
const youtubeEnabled = Boolean(YOUTUBE_CLIENT_ID && YOUTUBE_CLIENT_SECRET);
const YOUTUBE_UPLOAD_URL = "https://www.googleapis.com/upload/youtube/v3/videos";
const YOUTUBE_CHUNK_SIZE = 8 * 1024 * 1024;
const YOUTUBE_PRIVACY_LEVELS = new Set(["public", "unlisted", "private"]);
const YOUTUBE_TITLE_MAX = 100;
const YOUTUBE_DESCRIPTION_MAX_BYTES = 5000;
const YOUTUBE_UPLOAD_SCOPE = "https://www.googleapis.com/auth/youtube.upload";
const YOUTUBE_READ_SCOPES = [
  "https://www.googleapis.com/auth/youtube.readonly",
  "https://www.googleapis.com/auth/youtube.force-ssl",
];
const YOUTUBE_FORCE_SSL_SCOPE =
  "https://www.googleapis.com/auth/youtube.force-ssl";
const YOUTUBE_ANALYTICS_SCOPE = "https://www.googleapis.com/auth/yt-analytics.readonly";
const YOUTUBE_ID_PATTERN = /^[\w-]{1,64}$/;
const YOUTUBE_COMMENT_ID_PATTERN = /^[\w.-]{1,128}$/;
const YOUTUBE_COMMENT_FILTERS = new Set(["all", "unanswered", "answered", "unread"]);

// ============================================================
// CONFIGURATION GOOGLE DRIVE
// ============================================================
const GDRIVE_CLIENT_ID = env("GOOGLE_DRIVE_CLIENT_ID") || YOUTUBE_CLIENT_ID;
const GDRIVE_CLIENT_SECRET = env("GOOGLE_DRIVE_CLIENT_SECRET") || YOUTUBE_CLIENT_SECRET;
const GDRIVE_REDIRECT_URI =
  env("GOOGLE_DRIVE_REDIRECT_URI") || `${APP_URL}/googledrive/callback`;
const GDRIVE_SCOPES = (
  env("GOOGLE_DRIVE_SCOPES") ||
  "https://www.googleapis.com/auth/drive.file https://www.googleapis.com/auth/drive.readonly"
)
  .split(/[\s,]+/)
  .filter(Boolean)
  .join(" ");
const GDRIVE_API = "https://www.googleapis.com/drive/v3";
const GDRIVE_UPLOAD_URL = "https://www.googleapis.com/upload/drive/v3/files";
const MAX_GDRIVE_UPLOAD = 100 * 1024 * 1024;
const gdriveEnabled = Boolean(GDRIVE_CLIENT_ID && GDRIVE_CLIENT_SECRET);

// ============================================================
// CONFIGURATION GOOGLE PHOTOS (Picker API)
// ============================================================
const GPHOTOS_CLIENT_ID = env("GOOGLE_PHOTOS_CLIENT_ID") || GDRIVE_CLIENT_ID;
const GPHOTOS_CLIENT_SECRET = env("GOOGLE_PHOTOS_CLIENT_SECRET") || GDRIVE_CLIENT_SECRET;
const GPHOTOS_REDIRECT_URI =
  env("GOOGLE_PHOTOS_REDIRECT_URI") || `${APP_URL}/googlephotos/callback`;
const GPHOTOS_SCOPES = "https://www.googleapis.com/auth/photospicker.mediaitems.readonly";
const GPHOTOS_PICKER_API = "https://photospicker.googleapis.com/v1";
const MAX_GPHOTOS_DOWNLOAD = 100 * 1024 * 1024;
const GPHOTOS_SESSION_ID = /^[\w.~-]{1,256}$/;
const gphotosEnabled = Boolean(GPHOTOS_CLIENT_ID && GPHOTOS_CLIENT_SECRET);

// ============================================================
// CONFIGURATION CANVA
// ============================================================
const CANVA_CLIENT_ID = env("CANVA_CLIENT_ID");
const CANVA_CLIENT_SECRET = env("CANVA_CLIENT_SECRET");
const CANVA_REDIRECT_URI =
  env("CANVA_REDIRECT_URI") || `${APP_URL}/canva/callback`;
const CANVA_SCOPES =
  env("CANVA_SCOPES") ||
  "design:content:read design:content:write design:meta:read profile:read";
const CANVA_API_BASE = "https://api.canva.com/rest/v1";
const CANVA_AUTH_URL = "https://www.canva.com/api/oauth/authorize";
const canvaEnabled = Boolean(CANVA_CLIENT_ID && CANVA_CLIENT_SECRET);

// ============================================================
// CONFIGURATION DROPBOX
// ============================================================
const DROPBOX_APP_KEY = env("DROPBOX_APP_KEY");
const DROPBOX_APP_SECRET = env("DROPBOX_APP_SECRET");
const DROPBOX_REDIRECT_URI =
  env("DROPBOX_REDIRECT_URI") || `${APP_URL}/dropbox/callback`;
const DROPBOX_SCOPES = (
  env("DROPBOX_SCOPES") ||
  "account_info.read files.metadata.read files.content.read files.content.write"
)
  .split(/[\s,]+/)
  .filter(Boolean)
  .join(" ");
const DROPBOX_AUTH_URL = "https://www.dropbox.com/oauth2/authorize";
const DROPBOX_TOKEN_URL = "https://api.dropboxapi.com/oauth2/token";
const DROPBOX_API = "https://api.dropboxapi.com/2";
const DROPBOX_CONTENT_API = "https://content.dropboxapi.com/2";
const MAX_DROPBOX_UPLOAD = 100 * 1024 * 1024;
const dropboxEnabled = Boolean(DROPBOX_APP_KEY && DROPBOX_APP_SECRET);

// ============================================================
// CONFIGURATION INSTAGRAM (Unified Login / Facebook Login for Business + direct fallback)
// ============================================================
const INSTAGRAM_APP_ID = env("INSTAGRAM_APP_ID");
const INSTAGRAM_APP_SECRET = env("INSTAGRAM_APP_SECRET");
const META_APP_ID = env("META_APP_ID");
const META_APP_SECRET = env("META_APP_SECRET");
const META_IG_CONFIG_ID = env("META_IG_CONFIG_ID");
const INSTAGRAM_GRAPH_API = "https://graph.facebook.com/v26.0";
const INSTAGRAM_DIRECT_GRAPH_API = "https://graph.instagram.com";
const INSTAGRAM_DIRECT_AUTHORIZE_URL = "https://www.instagram.com/oauth/authorize";
const INSTAGRAM_DIRECT_TOKEN_URL = "https://api.instagram.com/oauth/access_token";
const INSTAGRAM_REDIRECT_URI =
  env("INSTAGRAM_REDIRECT_URI") ||
  (PUBLIC_API_URL ? `${PUBLIC_API_URL}/api/instagram/callback` : null);
const instagramDirectEnabled = Boolean(
  INSTAGRAM_APP_ID && INSTAGRAM_APP_SECRET && INSTAGRAM_REDIRECT_URI
);
const instagramUnifiedLoginEnabled = Boolean(
  META_APP_ID && META_APP_SECRET && META_IG_CONFIG_ID && INSTAGRAM_REDIRECT_URI
);
const instagramEnabled = instagramDirectEnabled || instagramUnifiedLoginEnabled;
const THREADS_APP_ID = env("THREADS_APP_ID");
const THREADS_APP_SECRET = env("THREADS_APP_SECRET");
const THREADS_REDIRECT_URI = env("THREADS_REDIRECT_URI") || `${APP_URL}/auth/threads/callback`;
const THREADS_SCOPES = (env("THREADS_SCOPES") || "threads_basic,threads_content_publish")
  .split(/[\s,]+/).filter(Boolean).join(",");
// Base sans version pour les endpoints OAuth (oauth/access_token, access_token,
// refresh_access_token) ; base versionnée (v1.0 par défaut) pour l'API Graph
// (/me, /{id}/threads, /{id}/threads_publish…), comme dans la doc Meta.
const THREADS_API = String(env("THREADS_API_BASE") || "https://graph.threads.net")
  .replace(/\/+$/, "").replace(/\/v\d+(\.\d+)?$/, "");
const THREADS_GRAPH_API = THREADS_API + "/" + (env("THREADS_API_VERSION") || "v1.0").replace(/^\/+|\/+$/g, "");
const threadsEnabled = Boolean(THREADS_APP_ID && THREADS_APP_SECRET && THREADS_REDIRECT_URI);

/* Additional social publishing providers. Credentials are supplied as Render
 * environment variables; end-user tokens are stored encrypted in Supabase. */
const META_GRAPH_API = `https://graph.facebook.com/${env("META_GRAPH_API_VERSION") || "v27.0"}`;
const FACEBOOK_REDIRECT_URI = env("FACEBOOK_REDIRECT_URI") || `${APP_URL}/auth/facebook/callback`;
const FACEBOOK_ENABLED = Boolean(META_APP_ID && META_APP_SECRET && FACEBOOK_REDIRECT_URI);

const LINKEDIN_CLIENT_ID = env("LINKEDIN_CLIENT_ID");
const LINKEDIN_CLIENT_SECRET = env("LINKEDIN_CLIENT_SECRET");
const LINKEDIN_REDIRECT_URI = env("LINKEDIN_REDIRECT_URI") || `${APP_URL}/auth/linkedin/callback`;
const LINKEDIN_API_VERSION = env("LINKEDIN_API_VERSION") || "202609";
const LINKEDIN_ENABLED = Boolean(LINKEDIN_CLIENT_ID && LINKEDIN_CLIENT_SECRET && LINKEDIN_REDIRECT_URI);

const X_CLIENT_ID = env("X_CLIENT_ID");
const X_CLIENT_SECRET = env("X_CLIENT_SECRET");
const X_REDIRECT_URI = env("X_REDIRECT_URI") || `${APP_URL}/auth/x/callback`;
const X_ENABLED = Boolean(X_CLIENT_ID && X_REDIRECT_URI);


const MASTODON_REDIRECT_URI = env("MASTODON_REDIRECT_URI") || `${APP_URL}/auth/mastodon/callback`;
const MASTODON_ENABLED = Boolean(MASTODON_REDIRECT_URI);
const BLUESKY_PDS_URL = String(env("BLUESKY_PDS_URL") || "https://bsky.social").replace(/\/+$/, "");
const SOCIAL_MANAGED_PROVIDERS = ["facebook", "linkedin", "x", "bluesky", "mastodon"];


// Erreur la plus fréquente avec Threads : utiliser l'App ID « principal » de
// l'app Meta au lieu du « Threads App ID » (Cas d'usage > Threads > Paramètres).
// Meta répond alors « Invalid parameter » à l'échange du code.
const threadsConfigWarnings = [];
if (THREADS_APP_ID && !/^\d+$/.test(THREADS_APP_ID)) {
  threadsConfigWarnings.push("THREADS_APP_ID doit être un identifiant numérique (le « Threads App ID »).");
}
if (THREADS_APP_ID && (THREADS_APP_ID === META_APP_ID || THREADS_APP_ID === INSTAGRAM_APP_ID)) {
  threadsConfigWarnings.push("THREADS_APP_ID est identique à l'App ID Meta/Instagram : utilisez le « Threads App ID » et le « Threads App Secret » de l'app.");
}
if (THREADS_APP_SECRET && (THREADS_APP_SECRET === META_APP_SECRET || THREADS_APP_SECRET === INSTAGRAM_APP_SECRET)) {
  threadsConfigWarnings.push("THREADS_APP_SECRET est identique au secret Meta/Instagram : utilisez le « Threads App Secret ».");
}
for (const warning of threadsConfigWarnings) console.warn("[threads:config]", warning);

// Transforme une réponse d'erreur Meta/Threads en message lisible, en gardant
// le détail utile (error_user_msg, code, sous-code) au lieu du seul
// « Invalid parameter ».
function threadsErrorMessage(data, fallback) {
  const err = data?.error && typeof data.error === "object" ? data.error : null;
  const base = err?.error_user_msg || err?.message || data?.error_message ||
    (typeof data?.error === "string" ? data.error : "") || fallback;
  const code = err?.code ?? data?.error_code;
  const subcode = err?.error_subcode;
  const title = err?.error_user_title && err.error_user_title !== base ? err.error_user_title + " — " : "";
  const suffix = code ? ` (code ${code}${subcode ? "/" + subcode : ""})` : "";
  return String(title + base + suffix);
}

// Domaine de repli : Meta documente désormais graph.threads.com, l'ancien
// graph.threads.net reste en service. On tente l'autre si le premier refuse.
const THREADS_API_FALLBACK = THREADS_API.includes("graph.threads.net")
  ? THREADS_API.replace("graph.threads.net", "graph.threads.com")
  : THREADS_API.includes("graph.threads.com")
  ? THREADS_API.replace("graph.threads.com", "graph.threads.net")
  : null;

// Conseil concret à ajouter aux erreurs Meta connues.
function threadsHint(message) {
  const m = String(message || "");
  if (/API access blocked|5258005/i.test(m)) {
    return " Meta bloque l'accès API de l'app : dans le tableau de bord Meta, vérifie qu'aucune restriction n'est signalée (Alertes / Qualité de l'app), que les permissions threads_basic et threads_content_publish sont actives, et, si l'app est en mode développement, que ton compte Threads est ajouté comme testeur et a accepté l'invitation (Threads > Paramètres > Compte > Autorisations du site web > Invitations).";
  }
  if (/1349245|not accepted the invite/i.test(m)) {
    return " Accepte l'invitation testeur dans Threads > Paramètres > Compte > Autorisations du site web > Invitations, puis réessaie.";
  }
  if (/redirect_uri/i.test(m)) {
    return " L'adresse de retour enregistrée dans Meta (cas d'usage Threads > Paramètres) doit être exactement THREADS_REDIRECT_URI.";
  }
  if (/used_authorization_code|4279030|expired_authorization_code/i.test(m)) {
    return " Relance simplement la connexion depuis la page Channels.";
  }
  if (/\(code 190|access token|session has expired/i.test(m)) {
    return " La connexion Threads a expiré : reconnecte le compte depuis la page Channels.";
  }
  if (/\(code (4|17|32|613)\b|rate limit|too many/i.test(m)) {
    return " Limite de requêtes Threads atteinte : réessaie dans quelques minutes.";
  }
  return "";
}

// Échange un jeton court (1 h) contre un jeton longue durée (60 j). Essaie le
// domaine configuré puis le domaine de repli. Renvoie null en cas d'échec.
async function exchangeThreadsLongLivedToken(shortToken) {
  let lastError = null;
  for (const base of [THREADS_API, THREADS_API_FALLBACK].filter(Boolean)) {
    const longUrl = new URL(base + "/access_token");
    longUrl.search = new URLSearchParams({
      grant_type: "th_exchange_token", client_secret: THREADS_APP_SECRET, access_token: shortToken,
    }).toString();
    try {
      const result = await fetchJson(longUrl.toString(), {}, 20000);
      if (result.response.ok && result.data?.access_token && Number(result.data?.expires_in)) {
        return { token: result.data.access_token, expiresIn: Number(result.data.expires_in), error: null };
      }
      lastError = threadsErrorMessage(result.data, "Threads long-lived token exchange failed");
      console.warn("[threads] long-lived exchange failed on", base, result.response.status, JSON.stringify(result.data || {}).slice(0, 500));
    } catch (error) {
      lastError = error?.message || "Threads long-lived token exchange failed";
      console.warn("[threads] long-lived exchange error on", base, lastError);
    }
  }
  return { token: null, expiresIn: 0, error: lastError };
}

// Durée de vie d'un jeton court Threads (1 h) quand Meta ne la donne pas.
const THREADS_SHORT_TOKEN_TTL_S = 3600;


// ============================================================
// CONFIGURATION TAGS
// ============================================================
const MAX_TAGS_PER_USER = Math.max(1, Number(env("MAX_TAGS_PER_USER") || 100));
const TAG_NAME_MAX = 50;
const TAG_COLOR_PATTERN = /^#[0-9a-f]{6}$/i;
const TAG_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// ============================================================
// CONFIGURATION GROUPES (colonnes du board Create)
// ============================================================
const MAX_GROUPS_PER_USER = Math.max(1, Number(env("MAX_GROUPS_PER_USER") || 50));
const GROUP_NAME_MAX = 50;
const GROUP_RESERVED_NAMES = new Set(["unassigned"]);

// ------------------------------------------------------------
// BLOC 1 — Configuration des saved replies
// ------------------------------------------------------------
const MAX_SAVED_REPLIES_PER_USER = Math.max(
  1,
  Number(env("MAX_SAVED_REPLIES_PER_USER") || 100)
);
const SAVED_REPLY_NAME_MAX = 100;
const SAVED_REPLY_CONTENT_MAX = 1000;
const SAVED_REPLY_ID_PATTERN = TAG_ID_PATTERN;

// ============================================================
// SECRETS : SIGNATURE DU STATE OAUTH + CHIFFREMENT DES TOKENS
// ============================================================
let OAUTH_STATE_SECRET =
  env("OAUTH_STATE_SECRET") ||
  META_APP_SECRET ||
  TIKTOK_CLIENT_SECRET ||
  INSTAGRAM_APP_SECRET ||
  PINTEREST_APP_SECRET ||
  YOUTUBE_CLIENT_SECRET ||
  CANVA_CLIENT_SECRET ||
  DROPBOX_APP_SECRET ||
  THREADS_APP_SECRET;
if (!OAUTH_STATE_SECRET && !IS_PRODUCTION) {
  OAUTH_STATE_SECRET = crypto.randomBytes(32).toString("hex");
}

const TOKEN_ENCRYPTION_KEY = env("TOKEN_ENCRYPTION_KEY")
  ? crypto.createHash("sha256").update(env("TOKEN_ENCRYPTION_KEY")).digest()
  : null;
const TOKEN_ENCRYPTION_REQUIRED = IS_PRODUCTION || Boolean(env("RENDER"));
const ENC_PREFIX = "enc:v1:";

function encryptSecret(value) {
  if (!value) return value ?? null;
  if (!TOKEN_ENCRYPTION_KEY) {
    if (TOKEN_ENCRYPTION_REQUIRED) {
      throw new Error(
        "TOKEN_ENCRYPTION_KEY must be configured on the production host before storing OAuth tokens"
      );
    }
    return value;
  }
  if (String(value).startsWith(ENC_PREFIX)) return value;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", TOKEN_ENCRYPTION_KEY, iv);
  const encrypted = Buffer.concat([
    cipher.update(String(value), "utf8"),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return ENC_PREFIX + Buffer.concat([iv, tag, encrypted]).toString("base64url");
}

function decryptSecret(value) {
  if (!value) return value ?? null;
  if (!String(value).startsWith(ENC_PREFIX)) return value;
  if (!TOKEN_ENCRYPTION_KEY) {
    throw new Error("TOKEN_ENCRYPTION_KEY is required to read encrypted tokens");
  }
  const raw = Buffer.from(String(value).slice(ENC_PREFIX.length), "base64url");
  const iv = raw.subarray(0, 12);
  const tag = raw.subarray(12, 28);
  const data = raw.subarray(28);
  const decipher = crypto.createDecipheriv("aes-256-gcm", TOKEN_ENCRYPTION_KEY, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]).toString("utf8");
}

function decryptTokenRow(row) {
  if (!row) return null;
  try {
    return {
      ...row,
      access_token: decryptSecret(row.access_token),
      refresh_token: decryptSecret(row.refresh_token),
    };
  } catch (error) {
    console.error("Token decryption failed:", error.message);
    return { ...row, access_token: null, refresh_token: null };
  }
}

// ============================================================
// VÉRIFICATION SUPABASE
// ============================================================
const missingVars = [
  ["SUPABASE_URL", SUPABASE_URL],
  ["SUPABASE_ANON_KEY", SUPABASE_ANON_KEY],
  ["SUPABASE_SERVICE_ROLE_KEY", SUPABASE_SERVICE_ROLE_KEY],
]
  .filter(([, value]) => !value)
  .map(([name]) => name);

if (missingVars.length > 0) {
  console.error("");
  console.error("Supabase non configuré. Variables manquantes :");
  for (const name of missingVars) console.error(` - ${name}`);
  console.error("");
  process.exit(1);
}

try {
  const parsed = new URL(SUPABASE_URL);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Protocole invalide");
  }
} catch {
  console.error("");
  console.error("SUPABASE_URL invalide :", JSON.stringify(SUPABASE_URL));
  console.error("");
  process.exit(1);
}

const SUPABASE_BASE_URL = SUPABASE_URL.replace(/\/+$/, "");
const SUPABASE_AUTH_BASE = `${SUPABASE_BASE_URL}/auth/v1`;

// ============================================================
// FAIL-FAST PRODUCTION
// ============================================================
if (IS_PRODUCTION) {
  const fatalMissing = [];
  if (!env("APP_URL") || APP_URL.startsWith("http://localhost")) {
    fatalMissing.push("APP_URL (URL du frontend de production)");
  }
  if (
    !env("OAUTH_REDIRECT_URL") ||
    DEFAULT_OAUTH_REDIRECT.startsWith("http://localhost")
  ) {
    fatalMissing.push("OAUTH_REDIRECT_URL");
  }
  if (!OAUTH_STATE_SECRET) {
    fatalMissing.push("OAUTH_STATE_SECRET (ou au moins un secret client OAuth)");
  }
  if (fatalMissing.length > 0) {
    console.error("");
    console.error("❌ Configuration de production incomplète :");
    for (const name of fatalMissing) console.error(` - ${name}`);
    console.error("");
    process.exit(1);
  }
}

// ============================================================
// CLIENTS SUPABASE
// ============================================================
const serverAuthOptions = {
  persistSession: false,
  autoRefreshToken: false,
  detectSessionInUrl: false,
};
const supabase = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
  auth: serverAuthOptions,
});
const supabaseAdmin = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
  auth: serverAuthOptions,
});
const supabaseOAuth = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
  auth: { ...serverAuthOptions, flowType: "implicit" },
});

// ============================================================
// RATE LIMITING (en mémoire)
// ============================================================
const TRUST_PROXY = env("TRUST_PROXY") === "1" || IS_PRODUCTION;
const TRUST_PROXY_HOPS = (() => {
  const n = Number(env("TRUST_PROXY_HOPS"));
  return Number.isSafeInteger(n) && n >= 1 ? n : 1;
})();

function getClientIp(req) {
  const forwarded = req.headers["x-forwarded-for"];
  if (TRUST_PROXY && typeof forwarded === "string") {
    const parts = forwarded
      .split(",")
      .map((part) => part.trim())
      .filter(Boolean);
    if (parts.length > 0) {
      return parts[Math.max(0, parts.length - TRUST_PROXY_HOPS)];
    }
  }
  return req.socket?.remoteAddress || "unknown";
}

function authAttemptKey(subjectType, subject, ip) {
  return crypto
    .createHmac("sha256", SUPABASE_SERVICE_ROLE_KEY)
    .update(`${subjectType}\0${subject}\0${ip}`)
    .digest("hex");
}

function authAttemptRateLimitError(retryAfter) {
  return new HttpError(
    429,
    "Too many failed authentication attempts. Please try again later.",
    "RATE_LIMITED",
    { "Retry-After": String(retryAfter) },
    retryAfter
  );
}

// ------------------------------------------------------------
// Fallback mémoire : rate limiting des tentatives d'authentification
// ------------------------------------------------------------
const authAttemptsMemory = new Map();
const AUTH_ATTEMPT_MAX = 5;
const AUTH_ATTEMPT_WINDOW_MS = 15 * 60 * 1000;
const AUTH_ATTEMPT_BLOCK_MS = 15 * 60 * 1000;

function checkAuthAttemptLimitMemory(attemptKey) {
  const now = Date.now();
  const entry = authAttemptsMemory.get(attemptKey);
  if (!entry) return;
  if (entry.blockedUntil && entry.blockedUntil > now) {
    throw authAttemptRateLimitError(
      Math.ceil((entry.blockedUntil - now) / 1000)
    );
  }
  if (now - entry.firstAt > AUTH_ATTEMPT_WINDOW_MS) {
    authAttemptsMemory.delete(attemptKey);
    return;
  }
  if (entry.count >= AUTH_ATTEMPT_MAX) {
    entry.blockedUntil = now + AUTH_ATTEMPT_BLOCK_MS;
    throw authAttemptRateLimitError(
      Math.ceil(AUTH_ATTEMPT_BLOCK_MS / 1000)
    );
  }
}

function recordAuthAttemptFailureMemory(attemptKey) {
  const now = Date.now();
  const entry = authAttemptsMemory.get(attemptKey);
  if (!entry || now - entry.firstAt > AUTH_ATTEMPT_WINDOW_MS) {
    authAttemptsMemory.set(attemptKey, {
      count: 1,
      firstAt: now,
      blockedUntil: null,
    });
    return;
  }
  entry.count += 1;
  entry.blockedUntil = null;
}

async function checkAuthAttemptLimit(attemptKey) {
  const { data, error } = await supabaseAdmin.rpc("auth_attempts_check", {
    p_attempt_key: attemptKey,
  });
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      console.warn(
        "[auth_attempts_check] migration manquante — fallback mémoire actif"
      );
      checkAuthAttemptLimitMemory(attemptKey);
      return;
    }
    throw dbError("auth_attempts_check", error);
  }
  const state = Array.isArray(data) ? data[0] : null;
  if (!state || typeof state.allowed !== "boolean") {
    throw dbError("auth_attempts_check", new Error("Invalid RPC response"));
  }
  if (!state.allowed) {
    const retryAfter = Number(state.retry_after);
    if (!Number.isSafeInteger(retryAfter) || retryAfter < 1) {
      throw dbError("auth_attempts_check", new Error("Invalid retry interval"));
    }
    throw authAttemptRateLimitError(retryAfter);
  }
}

async function recordAuthAttemptFailure(attemptKey) {
  const { error } = await supabaseAdmin.rpc("auth_attempts_record_failure", {
    p_attempt_key: attemptKey,
  });
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      recordAuthAttemptFailureMemory(attemptKey);
      return;
    }
    throw dbError("auth_attempts_record_failure", error);
  }
}

async function resetAuthAttemptFailures(attemptKey) {
  const { error } = await supabaseAdmin.rpc("auth_attempts_reset_success", {
    p_attempt_key: attemptKey,
  });
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      authAttemptsMemory.delete(attemptKey);
      return;
    }
    throw dbError("auth_attempts_reset_success", error);
  }
}

// ------------------------------------------------------------
// Rate limiters en mémoire
// ------------------------------------------------------------
function createRateLimiter({ windowMs, max, label, maxKeys = 50_000 }) {
  const hits = new Map();
  const cleaner = setInterval(() => {
    const cutoff = Date.now() - windowMs;
    for (const [key, timestamps] of hits) {
      const fresh = timestamps.filter((t) => t > cutoff);
      if (fresh.length === 0) hits.delete(key);
      else hits.set(key, fresh);
    }
  }, Math.min(windowMs, 5 * 60 * 1000));
  cleaner.unref?.();
  return {
    check(key) {
      const now = Date.now();
      const cutoff = now - windowMs;
      const timestamps = (hits.get(key) || []).filter((t) => t > cutoff);
      if (timestamps.length >= max) {
        const retryAfterMs = timestamps[0] + windowMs - now;
        console.warn(
          `[ratelimit:${label}] refusé (${timestamps.length}/${max} en ${windowMs / 1000}s)`
        );
        return { allowed: false, retryAfterSec: Math.ceil(retryAfterMs / 1000) };
      }
      timestamps.push(now);
      hits.delete(key);
      hits.set(key, timestamps);
      if (hits.size > maxKeys) {
        const oldest = hits.keys().next().value;
        hits.delete(oldest);
      }
      return { allowed: true, retryAfterSec: null };
    },
  };
}

const limiterStrict = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 10, label: "auth" });
const limiterRefresh = createRateLimiter({ windowMs: 10 * 60 * 1000, max: 30, label: "refresh" });
const limiterOauth = createRateLimiter({ windowMs: 10 * 60 * 1000, max: 30, label: "oauth" });
const limiterApi = createRateLimiter({ windowMs: 60 * 1000, max: 240, label: "api" });
const limiterAccount = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 10, label: "account" });
const limiterPublish = createRateLimiter({ windowMs: 60 * 60 * 1000, max: 20, label: "publish" });
const limiterPosts = createRateLimiter({ windowMs: 60 * 60 * 1000, max: 60, label: "posts" });
const limiterPasswordReset = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 3, label: "password-reset" });
const limiterMedia = createRateLimiter({ windowMs: 60 * 1000, max: 600, label: "media" });
const limiterTiktokWebhook = createRateLimiter({ windowMs: 60 * 1000, max: 600, label: "tiktok-webhook" });
const limiterCanva = createRateLimiter({ windowMs: 10 * 60 * 1000, max: 40, label: "canva" });
const limiterDropbox = createRateLimiter({ windowMs: 10 * 60 * 1000, max: 120, label: "dropbox" });
const limiterGDrive = createRateLimiter({ windowMs: 10 * 60 * 1000, max: 120, label: "gdrive" });
const limiterGPhotos = createRateLimiter({ windowMs: 10 * 60 * 1000, max: 240, label: "gphotos" });
const limiterTags = createRateLimiter({ windowMs: 60 * 1000, max: 60, label: "tags" });
const limiterGroups = createRateLimiter({ windowMs: 60 * 1000, max: 60, label: "groups" });
const limiterYouTubeRead = createRateLimiter({
  windowMs: 60 * 1000,
  max: 60,
  label: "youtube-read",
});
const limiterYouTubeWrite = createRateLimiter({
  windowMs: 60 * 1000,
  max: 30,
  label: "youtube-write",
});
const limiterSavedReplies = createRateLimiter({
  windowMs: 60 * 1000,
  max: 60,
  label: "saved-replies",
});

function enforce(limiter, key) {
  const { allowed, retryAfterSec } = limiter.check(key);
  if (!allowed) {
    throw new HttpError(
      429,
      "Too many requests. Please try again later.",
      "RATE_LIMITED",
      retryAfterSec ? { "Retry-After": String(retryAfterSec) } : undefined,
      retryAfterSec
    );
  }
}

const STRICT_PATHS = new Set([
  "/api/auth/login",
  "/api/auth/check-verification",
  "/api/auth/signup",
  "/api/auth/forgot-password",
  "/api/auth/reset-password",
]);
const PROVIDER_AUTH_PATH = /^\/api\/(tiktok|pinterest|youtube|canva|dropbox|googledrive|googlephotos|instagram)\/auth\//;

function pickLimiter(pathname) {
  if (STRICT_PATHS.has(pathname)) return limiterStrict;
  if (pathname === "/api/auth/refresh") return limiterRefresh;
  if (pathname.startsWith("/api/auth/") || PROVIDER_AUTH_PATH.test(pathname)) {
    return limiterOauth;
  }
  return limiterApi;
}

// ============================================================
// CORS + EN-TÊTES DE SÉCURITÉ
// ============================================================
function normalizeOrigin(value) {
  return String(value || "")
    .trim()
    .replace(/\/+$/, "");
}
const DEFAULT_ALLOWED_ORIGINS = [
  "http://localhost:5173",
  "http://127.0.0.1:5173",
  "https://stone-prod.vercel.app",
];
const extraAllowedOrigins = (env("ALLOWED_ORIGINS") || "")
  .split(",")
  .map(normalizeOrigin)
  .filter(Boolean);
const allowedOrigins = new Set(
  [
    ...DEFAULT_ALLOWED_ORIGINS,
    APP_URL,
    ...extraAllowedOrigins.filter((origin) => origin !== "*"),
  ]
    .map(normalizeOrigin)
    .filter(Boolean)
);

function isOriginAllowed(origin) {
  if (!origin || typeof origin !== "string") return false;
  const normalized = normalizeOrigin(origin);
  // Liste exacte uniquement : pas de motif générique (voir ALLOWED_ORIGINS).
  return allowedOrigins.has(normalized);
}

const warnedRejectedOrigins = new Set();
const CORS_ALLOWED_HEADERS = "Content-Type, Authorization, X-Requested-With";

function setCorsHeaders(req, res) {
  const origin = req.headers.origin;
  res.setHeader("Vary", "Origin");
  if (origin) {
    if (isOriginAllowed(origin)) {
      res.setHeader("Access-Control-Allow-Origin", normalizeOrigin(origin));
      res.setHeader("Access-Control-Allow-Credentials", "true");
      res.setHeader("Access-Control-Expose-Headers", "Retry-After, X-Stone-Server");
    } else if (
      warnedRejectedOrigins.size < 100 &&
      !warnedRejectedOrigins.has(origin)
    ) {
      warnedRejectedOrigins.add(origin);
      console.warn(`[cors] Origine refusée : ${origin}`);
    }
  }
  res.setHeader(
    "Access-Control-Allow-Methods",
    "GET, POST, PUT, PATCH, DELETE, OPTIONS"
  );
  res.setHeader("Access-Control-Allow-Headers", CORS_ALLOWED_HEADERS);
  res.setHeader("Access-Control-Max-Age", "86400");
}

function setSecurityHeaders(res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Stone-Server", "1");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'none'; frame-ancestors 'none'"
  );
  if (IS_PRODUCTION) {
    res.setHeader(
      "Strict-Transport-Security",
      "max-age=31536000; includeSubDomains"
    );
  }
}

// ============================================================
// VALIDATION DU redirectTo
// ============================================================
function sanitizeRedirectTo(value) {
  if (typeof value !== "string" || !value.trim()) {
    return DEFAULT_OAUTH_REDIRECT;
  }
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return DEFAULT_OAUTH_REDIRECT;
    }
    if (!isOriginAllowed(parsed.origin)) {
      console.warn(`[oauth] redirectTo refusé : ${parsed.origin}`);
      return DEFAULT_OAUTH_REDIRECT;
    }
    return parsed.toString();
  } catch {
    return DEFAULT_OAUTH_REDIRECT;
  }
}

// ============================================================
// RÉPONSES + ERREURS
// ============================================================
function newRequestId() {
  return crypto.randomUUID().slice(0, 8);
}

const REFRESH_COOKIE_NAME = "__Host-stone_refresh";
const REFRESH_COOKIE_MAX_AGE_SECONDS = 60 * 60 * 24 * 30;

function refreshCookieHeader(refreshToken) {
  return `${REFRESH_COOKIE_NAME}=${encodeURIComponent(refreshToken)}; Path=/; Max-Age=${REFRESH_COOKIE_MAX_AGE_SECONDS}; HttpOnly; Secure; SameSite=Lax`;
}

function clearRefreshCookieHeader() {
  return `${REFRESH_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;
}

function readRequestCookie(req, name) {
  const header = typeof req.headers.cookie === "string" ? req.headers.cookie : "";
  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) continue;
    if (part.slice(0, separator).trim() !== name) continue;
    const value = part.slice(separator + 1).trim();
    try {
      return decodeURIComponent(value);
    } catch {
      return value;
    }
  }
  return null;
}

function sendJson(res, statusCode, data, extraHeaders) {
  if (res.headersSent) {
    res.end();
    return;
  }

  let responseData = data;
  const refreshToken =
    data && typeof data === "object" && data.session &&
    typeof data.session.refresh_token === "string"
      ? data.session.refresh_token
      : null;
  const headers = { ...(extraHeaders || {}) };

  // Le refresh token reste dans un cookie HttpOnly et n'est jamais exposé au JS.
  if (refreshToken && refreshToken.length <= 4096) {
    headers["Set-Cookie"] = refreshCookieHeader(refreshToken);
    responseData = { ...data, session: { ...data.session } };
    delete responseData.session.refresh_token;
  }

  const payload = JSON.stringify(responseData);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
    ...headers,
  });
  res.end(payload);
}

function internalErrorResponse(res, requestId, error, context) {
  console.error(`[${requestId}] ${context}:`, error);
  if (res.headersSent) {
    res.end();
    return;
  }
  const message =
    error && typeof error.message === "string" && error.message
      ? error.message
      : "Internal server error";
  sendJson(res, 500, {
    success: false,
    error: IS_PRODUCTION ? "Internal server error" : message,
    request_id: requestId,
  });
}

function redirectTo(res, location) {
  if (res.headersSent) return;
  res.writeHead(302, {
    Location: location,
    "Content-Length": "0",
  });
  res.end();
}

// ============================================================
// CORPS DES REQUÊTES
// ============================================================
const MAX_JSON_BODY = 1024 * 1024;

function tooLargeError(message = "Request body too large") {
  return new HttpError(413, message, "BODY_TOO_LARGE", { Connection: "close" });
}

function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers["content-length"] || 0);
    if (declared > maxBytes) {
      reject(tooLargeError());
      return;
    }
    const chunks = [];
    let size = 0;
    let done = false;
    const finish = (fn, arg) => {
      if (done) return;
      done = true;
      fn(arg);
    };
    req.on("data", (chunk) => {
      if (done) return;
      size += chunk.length;
      if (size > maxBytes) {
        finish(reject, tooLargeError());
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => finish(resolve, Buffer.concat(chunks)));
    req.on("error", (error) => finish(reject, error));
    req.on("close", () => {
      if (!req.complete) finish(reject, new HttpError(400, "Request aborted"));
    });
  });
}

async function getJsonBody(req) {
  const raw = await readBody(req, MAX_JSON_BODY);
  if (raw.length === 0) return {};
  try {
    const parsed = JSON.parse(raw.toString("utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? parsed
      : {};
  } catch {
    throw new HttpError(400, "Invalid JSON");
  }
}

const getRawBody = (req) => readBody(req, MAX_JSON_BODY);

// ============================================================
// MULTIPART
// ============================================================
function parseMultipart(req, { fileField, maxSize }) {
  return new Promise((resolve, reject) => {
    let bb;
    try {
      bb = busboy({
        headers: req.headers,
        limits: {
          fileSize: maxSize,
          files: 1,
          fields: 20,
          fieldSize: 16 * 1024,
          parts: 30,
        },
      });
    } catch {
      reject(new HttpError(400, "Invalid multipart request"));
      return;
    }
    const fields = {};
    const chunks = [];
    let fileFound = false;
    let tooLarge = false;
    let mimeType = "";
    let fileName = "";
    let settled = false;
    const settle = (fn, arg) => {
      if (settled) return;
      settled = true;
      fn(arg);
    };
    bb.on("file", (fieldname, file, info) => {
      if (fieldname !== fileField || fileFound) {
        file.resume();
        return;
      }
      fileFound = true;
      mimeType = info?.mimeType || "";
      fileName = info?.filename || "";
      file.on("data", (chunk) => chunks.push(chunk));
      file.on("limit", () => {
        tooLarge = true;
      });
    });
    bb.on("field", (name, value) => {
      fields[name] = value;
    });
    bb.on("filesLimit", () =>
      settle(reject, new HttpError(400, "Too many files"))
    );
    bb.on("partsLimit", () =>
      settle(reject, new HttpError(400, "Too many fields"))
    );
    bb.on("close", () => {
      if (tooLarge) {
        settle(reject, new HttpError(400, "File too large", "FILE_TOO_LARGE"));
        return;
      }
      if (!fileFound) {
        settle(reject, new HttpError(400, "No file", "NO_FILE"));
        return;
      }
      settle(resolve, {
        buffer: Buffer.concat(chunks),
        mimeType,
        fileName,
        fields,
      });
    });
    bb.on("error", () =>
      settle(reject, new HttpError(400, "Could not read the uploaded file."))
    );
    req.on("close", () => {
      if (!req.complete) {
        settle(reject, new HttpError(400, "Upload aborted"));
      }
    });
    req.on("error", () => settle(reject, new HttpError(400, "Upload aborted")));
    req.pipe(bb);
  });
}

function parseMultipartFiles(req, { fileField, maxFiles, maxFileSize }) {
  return new Promise((resolve, reject) => {
    let bb;
    try {
      bb = busboy({
        headers: req.headers,
        limits: {
          fileSize: maxFileSize,
          files: maxFiles,
          fields: 30,
          fieldSize: 16 * 1024,
          parts: maxFiles + 40,
        },
      });
    } catch {
      reject(new HttpError(400, "Invalid multipart request"));
      return;
    }
    const fields = {};
    const files = [];
    let tooLarge = false;
    let tooMany = false;
    let settled = false;
    const settle = (fn, arg) => {
      if (settled) return;
      settled = true;
      fn(arg);
    };
    bb.on("file", (fieldname, file, info) => {
      if (fieldname !== fileField) {
        file.resume();
        return;
      }
      const chunks = [];
      file.on("data", (chunk) => chunks.push(chunk));
      file.on("limit", () => {
        tooLarge = true;
      });
      file.on("end", () => {
        files.push({
          buffer: Buffer.concat(chunks),
          mimeType: info?.mimeType || "",
          fileName: info?.filename || "",
        });
      });
    });
    bb.on("field", (name, value) => {
      fields[name] = value;
    });
    bb.on("filesLimit", () => {
      tooMany = true;
    });
    bb.on("partsLimit", () =>
      settle(reject, new HttpError(400, "Too many fields"))
    );
    bb.on("close", () => {
      if (tooLarge) {
        settle(reject, new HttpError(400, "File too large", "FILE_TOO_LARGE"));
        return;
      }
      if (tooMany) {
        settle(reject, new HttpError(400, "Too many files", "TOO_MANY_FILES"));
        return;
      }
      if (files.length === 0) {
        settle(reject, new HttpError(400, "No file", "NO_FILE"));
        return;
      }
      settle(resolve, { files, fields });
    });
    bb.on("error", () =>
      settle(reject, new HttpError(400, "Could not read the uploaded files."))
    );
    req.on("close", () => {
      if (!req.complete) {
        settle(reject, new HttpError(400, "Upload aborted"));
      }
    });
    req.on("error", () => settle(reject, new HttpError(400, "Upload aborted")));
    req.pipe(bb);
  });
}

// ------------------------------------------------------------
// ✅ parseMultipartAny : équivalent `multer.any()`
// ------------------------------------------------------------
function parseMultipartAny(
  req,
  {
    maxFiles = MAX_POST_FILES,
    maxFileSize = MAX_POST_FILE_SIZE,
    maxFieldSize = 1024 * 1024,
    requireFile = false,
    maxTotalBytes = 0,
  } = {}
) {
  return new Promise((resolve, reject) => {
    let bb;
    try {
      bb = busboy({
        headers: req.headers,
        limits: {
          fileSize: maxFileSize,
          files: maxFiles,
          fields: 20,
          fieldSize: maxFieldSize,
          parts: maxFiles + 40,
        },
      });
    } catch {
      reject(new HttpError(400, "Invalid multipart request"));
      return;
    }
    const fields = {};
    const files = [];
    let tooLarge = false;
    let tooMany = false;
    let settled = false;
    const settle = (fn, arg) => {
      if (settled) return;
      settled = true;
      fn(arg);
    };
    let aborted = false;
    let receivedBytes = 0;
    const liveChunks = [];
    // Plafond réel sur les octets reçus : le Content-Length peut être absent
    // (Transfer-Encoding: chunked) ou mensonger, il ne protège donc pas la mémoire.
    if (maxTotalBytes > 0) {
      req.on("data", (chunk) => {
        if (aborted) return;
        receivedBytes += chunk.length;
        if (receivedBytes > maxTotalBytes) {
          aborted = true;
          settle(reject, tooLargeError("Post media is too large."));
          files.length = 0;
          for (const list of liveChunks) list.length = 0;
          liveChunks.length = 0;
          req.unpipe(bb);
          bb.destroy();
          req.resume();
        }
      });
    }
    bb.on("file", (fieldname, file, info) => {
      const chunks = [];
      liveChunks.push(chunks);
      file.on("error", () => {});
      file.on("data", (chunk) => {
        if (!aborted) chunks.push(chunk);
      });
      file.on("limit", () => {
        tooLarge = true;
      });
      file.on("end", () => {
        if (tooLarge || aborted) return;
        files.push({
          fieldname,
          buffer: Buffer.concat(chunks),
          mimeType: info?.mimeType || "",
          fileName: info?.filename || "",
        });
      });
    });
    bb.on("field", (name, value) => {
      fields[name] = value;
    });
    bb.on("filesLimit", () => {
      tooMany = true;
    });
    bb.on("partsLimit", () =>
      settle(reject, new HttpError(400, "Too many fields", "TOO_MANY_FIELDS"))
    );
    bb.on("close", () => {
      if (tooLarge) {
        settle(reject, new HttpError(400, "File too large", "FILE_TOO_LARGE"));
        return;
      }
      if (tooMany) {
        settle(reject, new HttpError(400, "Too many files", "TOO_MANY_FILES"));
        return;
      }
      if (requireFile && files.length === 0) {
        settle(reject, new HttpError(400, "No file", "NO_FILE"));
        return;
      }
      settle(resolve, { files, fields });
    });
    bb.on("error", () =>
      settle(reject, new HttpError(400, "Could not read the uploaded files."))
    );
    req.on("close", () => {
      if (!req.complete) {
        settle(reject, new HttpError(400, "Upload aborted"));
      }
    });
    req.on("error", () => settle(reject, new HttpError(400, "Upload aborted")));
    req.pipe(bb);
  });
}

// ============================================================
// VALIDATION DU TYPE DE FICHIER (magic bytes)
// ============================================================
const ALLOWED_AVATAR_TYPES = ["image/png", "image/jpeg", "image/webp", "image/gif"];
const AVATAR_EXTENSIONS = {
  "image/png": "png",
  "image/jpeg": "jpg",
  "image/webp": "webp",
  "image/gif": "gif",
};

function sniffImageType(buffer) {
  if (!buffer || buffer.length < 12) return null;
  if (buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47) {
    return "image/png";
  }
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return "image/jpeg";
  }
  if (buffer[0] === 0x47 && buffer[1] === 0x49 && buffer[2] === 0x46 && buffer[3] === 0x38) {
    return "image/gif";
  }
  if (
    buffer.toString("ascii", 0, 4) === "RIFF" &&
    buffer.toString("ascii", 8, 12) === "WEBP"
  ) {
    return "image/webp";
  }
  return null;
}

function sniffVideoType(buffer) {
  if (!buffer || buffer.length < 12) return null;
  if (buffer.toString("ascii", 4, 8) === "ftyp") {
    return buffer.toString("ascii", 8, 12) === "qt  "
      ? "video/quicktime"
      : "video/mp4";
  }
  if (buffer[0] === 0x1a && buffer[1] === 0x45 && buffer[2] === 0xdf && buffer[3] === 0xa3) {
    return "video/webm";
  }
  return null;
}

function extractAvatarStoragePath(filePathOrUrl) {
  const marker = `/storage/v1/object/public/${AVATAR_BUCKET}/`;
  const markerIndex = filePathOrUrl.indexOf(marker);
  if (markerIndex !== -1) {
    const raw = filePathOrUrl.slice(markerIndex + marker.length).split("?")[0];
    try {
      return decodeURIComponent(raw);
    } catch {
      return null;
    }
  }
  if (!filePathOrUrl.startsWith("http")) return filePathOrUrl;
  return null;
}

function isOwnedAvatarPath(storagePath, userId) {
  if (typeof storagePath !== "string") return false;
  if (storagePath.includes("..")) return false;
  if (storagePath.startsWith("/")) return false;
  return storagePath.startsWith(`${userId}/`);
}

// ============================================================
// LIMITE DE CONCURRENCE DES UPLOADS
// ============================================================
const MAX_VIDEO_UPLOADS = Math.max(1, Number(env("MAX_VIDEO_UPLOADS") || 2));
const MAX_VIDEO_QUEUE = 10;
const VIDEO_QUEUE_TIMEOUT_MS = 60_000;
let activeVideoUploads = 0;
const videoUploadWaiters = [];

const busyError = () =>
  new HttpError(
    503,
    "Server is busy processing uploads. Try again shortly.",
    "UPLOAD_QUEUE_FULL"
  );

function acquireVideoSlot() {
  if (activeVideoUploads < MAX_VIDEO_UPLOADS) {
    activeVideoUploads++;
    return Promise.resolve();
  }
  if (videoUploadWaiters.length >= MAX_VIDEO_QUEUE) {
    return Promise.reject(busyError());
  }
  return new Promise((resolve, reject) => {
    const waiter = {
      resolve: () => {
        clearTimeout(waiter.timer);
        resolve();
      },
    };
    waiter.timer = setTimeout(() => {
      const index = videoUploadWaiters.indexOf(waiter);
      if (index !== -1) videoUploadWaiters.splice(index, 1);
      reject(busyError());
    }, VIDEO_QUEUE_TIMEOUT_MS);
    videoUploadWaiters.push(waiter);
  });
}

function releaseVideoSlot() {
  const next = videoUploadWaiters.shift();
  if (next) {
    next.resolve();
  } else {
    activeVideoUploads = Math.max(0, activeVideoUploads - 1);
  }
}

// ============================================================
// AUTHENTIFICATION (avec cache court)
// ============================================================
const AUTH_CACHE_TTL_MS = 20_000;
const AUTH_CACHE_MAX = 2_000;
const authCache = new Map();

function authCacheGet(token) {
  const key = sha256(token);
  const entry = authCache.get(key);
  if (!entry) return null;
  if (entry.expires <= Date.now()) {
    authCache.delete(key);
    return null;
  }
  return entry.user;
}

function authCacheSet(token, user) {
  if (authCache.size >= AUTH_CACHE_MAX) {
    authCache.delete(authCache.keys().next().value);
  }
  authCache.set(sha256(token), {
    user,
    expires: Date.now() + AUTH_CACHE_TTL_MS,
  });
}

function authCacheInvalidateUser(userId) {
  for (const [key, entry] of authCache) {
    if (entry.user?.id === userId) authCache.delete(key);
  }
}
setInterval(() => {
  const now = Date.now();
  for (const [key, entry] of authCache) {
    if (entry.expires <= now) authCache.delete(key);
  }
}, 60_000).unref?.();

async function getAuthenticatedUser(req) {
  const authorization = req.headers.authorization;
  if (!authorization) {
    return {
      user: null,
      token: null,
      error: "Missing Authorization header",
      code: "NO_TOKEN",
    };
  }
  const token = authorization.replace(/^Bearer\s+/i, "").trim();
  if (!token || token.length > 4096) {
    return {
      user: null,
      token: null,
      error: "Missing access token",
      code: "NO_TOKEN",
    };
  }
  const cached = authCacheGet(token);
  if (cached) return { user: cached, token, error: null, code: null };
  const {
    data: { user },
    error,
  } = await supabase.auth.getUser(token);
  if (error || !user) {
    const isExpired = Boolean(error?.message?.toLowerCase().includes("expired"));
    return {
      user: null,
      token: null,
      error: isExpired ? "Session expired" : "Invalid or expired session",
      code: isExpired ? "TOKEN_EXPIRED" : "INVALID_TOKEN",
    };
  }
  authCacheSet(token, user);
  return { user, token, error: null, code: null };
}

async function adminUpdateUser(userId, attributes) {
  const result = await supabaseAdmin.auth.admin.updateUserById(userId, attributes);
  authCacheInvalidateUser(userId);
  return result;
}

// ============================================================
// JETON DE RÉCUPÉRATION
// ============================================================
function decodeJwtPayload(token) {
  try {
    const parts = String(token).split(".");
    if (parts.length !== 3) return null;
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    return payload && typeof payload === "object" ? payload : null;
  } catch {
    return null;
  }
}

function isRecoverySessionToken(token) {
  const payload = decodeJwtPayload(token);
  if (!payload) return false;
  const amr = Array.isArray(payload.amr) ? payload.amr : [];
  const viaRecovery = amr.some(
    (entry) => entry?.method === "recovery" || entry?.method === "otp"
  );
  if (!viaRecovery) return false;
  const issuedAt = Number(payload.iat);
  if (!Number.isFinite(issuedAt)) return false;
  return Date.now() / 1000 - issuedAt <= RECOVERY_TOKEN_MAX_AGE_SEC;
}

// ============================================================
// MFA — AAL & FACTEURS (helpers)
// ============================================================
function isTotp(f) {
  return f?.factor_type === "totp" || f?.type === "totp";
}
function getTokenAal(token) {
  if (!token) return null;
  const payload = decodeJwtPayload(token);
  return typeof payload?.aal === "string" ? payload.aal : null;
}
function getTokenSessionId(token) {
  if (!token) return null;
  const sessionId = decodeJwtPayload(token)?.session_id;
  return typeof sessionId === "string" &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(sessionId)
    ? sessionId
    : null;
}
function userHasVerifiedMfa(user) {
  const factors = Array.isArray(user?.factors) ? user.factors : [];
  return factors.some((f) => f?.status === "verified" && isTotp(f));
}
function verifiedFactorsOf(user) {
  const factors = Array.isArray(user?.factors) ? user.factors : [];
  return factors.filter((f) => f?.status === "verified");
}

// ------------------------------------------------------------
// Fallback mémoire si la table `mfa_verified_sessions` n'existe pas encore
// ------------------------------------------------------------
const mfaVerifiedMemory = new Map();
const MFA_MEMORY_MAX = 10_000;

// Valeur stockée : date de vérification (ms). Le step-up (TTL court) et la porte
// globale (fenêtre longue) en dérivent chacun leur propre échéance.
function readVerifiedMfaSessionMemory(userId, sessionId, windowMs) {
  const key = `${userId}:${sessionId}`;
  const verifiedAt = mfaVerifiedMemory.get(key);
  if (!verifiedAt) return false;
  if (verifiedAt + MFA_GATE_WINDOW_MS <= Date.now()) {
    mfaVerifiedMemory.delete(key);
    return false;
  }
  return verifiedAt + windowMs > Date.now();
}

function writeVerifiedMfaSessionMemory(userId, sessionId) {
  if (mfaVerifiedMemory.size >= MFA_MEMORY_MAX) {
    mfaVerifiedMemory.delete(mfaVerifiedMemory.keys().next().value);
  }
  mfaVerifiedMemory.set(`${userId}:${sessionId}`, Date.now());
}
setInterval(() => {
  const now = Date.now();
  for (const [key, verifiedAt] of mfaVerifiedMemory) {
    if (verifiedAt + MFA_GATE_WINDOW_MS <= now) mfaVerifiedMemory.delete(key);
  }
}, 60_000).unref?.();

const MFA_STEP_UP_TTL_MS = MFA_VERIFIED_SESSION_TTL_MINUTES * 60_000;

/**
 * Cherche une vérification MFA (passkey / code de secours) pour cette session.
 *  - mode "step-up" : vérifiée il y a moins de MFA_VERIFIED_SESSION_TTL_MINUTES
 *    (opérations sensibles, statut « requires_challenge ») ;
 *  - mode "gate"    : vérifiée il y a moins de MFA_GATE_WINDOW_HOURS
 *    (autorise l'usage normal de l'API).
 */
async function findVerifiedMfaSession(userId, sessionId, windowMs) {
  if (!sessionId) return false;
  const nowMs = Date.now();
  const gateCutoff = new Date(nowMs - MFA_GATE_WINDOW_MS).toISOString();
  const { error: purgeError } = await supabaseAdmin
    .from("mfa_verified_sessions")
    .delete()
    .eq("user_id", userId)
    .lte("verified_at", gateCutoff);
  if (purgeError) {
    if (isSchemaCacheMissingError(purgeError)) {
      return readVerifiedMfaSessionMemory(userId, sessionId, windowMs);
    }
    throw dbError("mfa_verified_sessions.purge", purgeError);
  }
  const { data, error } = await supabaseAdmin
    .from("mfa_verified_sessions")
    .select("session_id")
    .eq("user_id", userId)
    .eq("session_id", sessionId)
    .gt("verified_at", new Date(nowMs - windowMs).toISOString())
    .maybeSingle();
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      return readVerifiedMfaSessionMemory(userId, sessionId, windowMs);
    }
    throw dbError("mfa_verified_sessions.lookup", error);
  }
  return Boolean(data);
}

function hasVerifiedMfaSession(userId, sessionId) {
  return findVerifiedMfaSession(userId, sessionId, MFA_STEP_UP_TTL_MS);
}

function hasMfaGateSession(userId, sessionId) {
  return findVerifiedMfaSession(userId, sessionId, MFA_GATE_WINDOW_MS);
}

/** true si la session courante doit encore passer le défi MFA pour utiliser l'API. */
async function mfaGatePending(user, token) {
  if (!userHasVerifiedMfa(user)) return false;
  if (getTokenAal(token) === "aal2") return false;
  return !(await hasMfaGateSession(user.id, getTokenSessionId(token)));
}

async function recordVerifiedMfaSession(userId, sessionId, method) {
  const now = new Date();
  const expiresAt = new Date(
    now.getTime() + MFA_VERIFIED_SESSION_TTL_MINUTES * 60_000
  );
  const { error } = await supabaseAdmin.from("mfa_verified_sessions").upsert(
    {
      user_id: userId,
      session_id: sessionId,
      method,
      verified_at: now.toISOString(),
      expires_at: expiresAt.toISOString(),
    },
    { onConflict: "user_id,session_id" }
  );
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      writeVerifiedMfaSessionMemory(userId, sessionId);
      return;
    }
    throw dbError("mfa_verified_sessions.upsert", error);
  }
}

async function requireAal2(user, token) {
  if (!userHasVerifiedMfa(user)) return;
  if (getTokenAal(token) === "aal2") return;
  if (await hasVerifiedMfaSession(user.id, getTokenSessionId(token))) return;
  throw new HttpError(
    403,
    "Two-factor verification required. Complete the MFA challenge, then try again.",
    "MFA_REQUIRED"
  );
}

const RECOVERY_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

function recoveryCodeHash(code) {
  if (!RECOVERY_CODE_PEPPER || Buffer.byteLength(RECOVERY_CODE_PEPPER) < 32) {
    throw new HttpError(
      503,
      "Recovery codes are temporarily unavailable",
      "RECOVERY_CODES_UNAVAILABLE"
    );
  }
  return crypto
    .createHmac("sha256", RECOVERY_CODE_PEPPER)
    .update(code)
    .digest("hex");
}

function generateRecoveryCode() {
  const bytes = crypto.randomBytes(10);
  const raw = Array.from(bytes, (byte) => RECOVERY_CODE_ALPHABET[byte & 31]).join("");
  return `${raw.slice(0, 5)}-${raw.slice(5)}`;
}

async function getLatestRecoveryCodeBatch(userId) {
  const { data, error } = await supabaseAdmin
    .from("mfa_recovery_codes")
    .select("batch_id,created_at")
    .eq("user_id", userId)
    .order("created_at", { ascending: false })
    .limit(1)
    .maybeSingle();
  if (error) throw dbError("mfa_recovery_codes.latest_batch", error);
  return data;
}

async function getRemainingRecoveryCodeCount(userId, batchId) {
  const { count, error } = await supabaseAdmin
    .from("mfa_recovery_codes")
    .select("id", { count: "exact", head: true })
    .eq("user_id", userId)
    .eq("batch_id", batchId)
    .is("used_at", null);
  if (error) throw dbError("mfa_recovery_codes.remaining_count", error);
  if (!Number.isSafeInteger(count)) {
    throw dbError("mfa_recovery_codes.remaining_count", new Error("Invalid row count"));
  }
  return count;
}

async function replaceRecoveryCodeBatch(userId, batchId, hashes) {
  const { error } = await supabaseAdmin.rpc("mfa_recovery_replace_codes", {
    p_user_id: userId,
    p_batch_id: batchId,
    p_code_hashes: hashes,
  });
  if (error) throw dbError("mfa_recovery_replace_codes", error);
}

function sendSecurityEmail(userId, type, meta = {}) {
  if (!userId || typeof type !== "string" || !type) {
    throw new Error("Invalid security email event");
  }
  void meta;
  console.warn(`[security-email] not sent: provider not configured (${type})`);
  return false;
}

const WEBAUTHN_ALLOWED_TRANSPORTS = new Set([
  "ble",
  "hybrid",
  "internal",
  "nfc",
  "smart-card",
  "usb",
]);

function validateWebAuthnResponse(response) {
  if (
    !response ||
    typeof response !== "object" ||
    Array.isArray(response) ||
    typeof response.id !== "string" ||
    response.id.length < 1 ||
    response.id.length > 2048 ||
    typeof response.rawId !== "string" ||
    response.rawId.length < 1 ||
    response.rawId.length > 2048 ||
    response.id !== response.rawId ||
    response.type !== "public-key" ||
    !response.response ||
    typeof response.response !== "object" ||
    Array.isArray(response.response)
  ) {
    throw new HttpError(400, "Invalid WebAuthn response", "INVALID_WEBAUTHN_RESPONSE");
  }
  if (Buffer.byteLength(JSON.stringify(response)) > 64 * 1024) {
    throw new HttpError(400, "Invalid WebAuthn response", "INVALID_WEBAUTHN_RESPONSE");
  }
}

function normalizedWebAuthnTransports(transports) {
  if (!Array.isArray(transports)) return [];
  return transports.filter(
    (transport) =>
      typeof transport === "string" && WEBAUTHN_ALLOWED_TRANSPORTS.has(transport)
  );
}

function requireTotpForPasskey(user) {
  if (!userHasVerifiedMfa(user)) {
    throw new HttpError(400, "Enable an authenticator before using passkeys", "MFA_NOT_ENABLED");
  }
}

async function createWebAuthnChallenge(userId, sessionId, purpose, challenge) {
  const { error } = await supabaseAdmin.rpc("webauthn_create_challenge", {
    p_user_id: userId,
    p_session_id: sessionId,
    p_purpose: purpose,
    p_challenge: challenge,
  });
  if (error) throw dbError("webauthn_create_challenge", error);
}

async function consumeWebAuthnChallenge(userId, sessionId, purpose) {
  const { data, error } = await supabaseAdmin.rpc("webauthn_consume_challenge", {
    p_user_id: userId,
    p_session_id: sessionId,
    p_purpose: purpose,
  });
  if (error) throw dbError("webauthn_consume_challenge", error);
  if (!Array.isArray(data) || typeof data[0]?.challenge !== "string") {
    throw new HttpError(400, "WebAuthn challenge is invalid or expired", "INVALID_WEBAUTHN_CHALLENGE");
  }
  return data[0].challenge;
}

async function getWebAuthnCredentials(userId) {
  const { data, error } = await supabaseAdmin
    .from("webauthn_credentials")
    .select("id,credential_id,transports,name,created_at,last_used_at")
    .eq("user_id", userId)
    .order("created_at", { ascending: true });
  if (error) throw dbError("webauthn_credentials.list", error);
  if (!Array.isArray(data)) {
    throw dbError("webauthn_credentials.list", new Error("Invalid row list"));
  }
  return data;
}

// ============================================================
// MFA — DETECTION PASSWORD VS OAUTH
// ============================================================
function userHasPassword(user) {
  const identities = Array.isArray(user?.identities) ? user.identities : [];
  if (identities.length === 0) return true;
  return identities.some((i) => i?.provider === "email");
}

function userPrimaryProvider(user) {
  const identities = Array.isArray(user?.identities) ? user.identities : [];
  const external = identities.find((i) => i?.provider && i.provider !== "email");
  return external?.provider || "email";
}

// ============================================================
// MFA — PROXY SUPABASE AUTH
// ============================================================
async function supabaseAuthRequest(pathname, { method = "GET", token, json } = {}) {
  const headers = {
    apikey: SUPABASE_ANON_KEY,
    Authorization: `Bearer ${token}`,
    "X-Client-Info": "stone-server/1.0",
  };
  let body;
  if (json) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(json);
  }
  let result;
  try {
    result = await fetchJson(
      `${SUPABASE_AUTH_BASE}${pathname}`,
      { method, headers, body },
      20_000
    );
  } catch (error) {
    throw upstreamError("Supabase Auth", error);
  }
  const { response, data } = result;
  if (!response.ok) {
    const msg =
      data?.msg ||
      data?.message ||
      data?.error_description ||
      (typeof data?.error === "string" ? data.error : null) ||
      `Supabase Auth error (HTTP ${response.status})`;
    throw new HttpError(
      response.status === 429 ? 429 : response.status >= 500 ? 502 : 400,
      msg,
      data?.error_code || data?.code || "SUPABASE_AUTH_ERROR"
    );
  }
  return data;
}

function toPublicFactor(f) {
  return {
    id: f.id,
    friendlyName: f.friendly_name || f.friendlyName || null,
    friendly_name: f.friendly_name || f.friendlyName || null,
    factorType: f.type || f.factor_type || "totp",
    status: f.status || "unverified",
    createdAt: f.created_at || f.createdAt || null,
    created_at: f.created_at || f.createdAt || null,
  };
}

async function verifyMfaCode(factorId, code, token) {
  const challenge = await supabaseAuthRequest(
    `/factors/${encodeURIComponent(factorId)}/challenge`,
    { method: "POST", token, json: {} }
  );
  const challengeId = challenge?.id;
  if (!challengeId) {
    throw new HttpError(
      502,
      "Supabase did not return a challenge",
      "MFA_NO_CHALLENGE"
    );
  }
  const verify = await supabaseAuthRequest(
    `/factors/${encodeURIComponent(factorId)}/verify`,
    {
      method: "POST",
      token,
      json: { challenge_id: challengeId, code },
    }
  );
  if (!verify?.access_token || !verify?.refresh_token) {
    throw new HttpError(
      502,
      "Supabase did not return a session",
      "MFA_NO_SESSION"
    );
  }
  const aal = getTokenAal(verify.access_token);
  if (aal !== "aal2") {
    console.warn(`[mfa] verify returned aal=${aal} instead of aal2`);
  }
  return verify;
}

async function verifyMfaCodeWithAttempts(factorId, code, token, attemptKey) {
  try {
    const session = await verifyMfaCode(factorId, code, token);
    await resetAuthAttemptFailures(attemptKey);
    return session;
  } catch (error) {
    if (!(error instanceof HttpError) || error.status !== 400) throw error;
    await recordAuthAttemptFailure(attemptKey);
    throw new HttpError(400, "Invalid authenticator code", "INVALID_MFA_CODE");
  }
}

// ============================================================
// NORMALISATION UTILISATEUR
// ============================================================
function resolveAvatar(metadata) {
  if (typeof metadata.custom_avatar_url === "string") {
    return metadata.custom_avatar_url;
  }
  return metadata.avatar_url || metadata.avatarUrl || metadata.picture || "";
}

function formatUser(user) {
  if (!user) return null;
  const metadata = user.user_metadata || {};
  const hasPassword = userHasPassword(user);
  const provider = userPrimaryProvider(user);
  const fullName = metadata.full_name || metadata.name || "";
  const [guessedFirst, ...guessedRest] = fullName.split(" ").filter(Boolean);
  return {
    id: user.id,
    email: user.email || "",
    first_name:
      metadata.first_name ||
      metadata.firstName ||
      metadata.given_name ||
      guessedFirst ||
      "",
    last_name:
      metadata.last_name ||
      metadata.lastName ||
      metadata.family_name ||
      guessedRest.join(" ") ||
      "",
    avatar_url: resolveAvatar(metadata),
    bio: metadata.bio || "",
    email_confirmed_at: user.email_confirmed_at || null,
    created_at: user.created_at || null,
    subscription: user.app_metadata?.subscription || null,
    mfa_enabled: userHasVerifiedMfa(user),
    hasPassword,
    provider,
  };
}

const sessionPayload = (session) =>
  session
    ? {
        access_token: session.access_token,
        refresh_token: session.refresh_token,
      }
    : null;

// ============================================================
// APP_METADATA
// ============================================================
async function getAppMetadata(userId) {
  const { data, error } = await supabaseAdmin.auth.admin.getUserById(userId);
  if (error) {
    if (error.status === 404 || /not found/i.test(error.message || "")) {
      throw new HttpError(404, "User not found", "USER_NOT_FOUND");
    }
    throw dbError("auth.admin.getUserById", error);
  }
  if (!data?.user) {
    throw new HttpError(404, "User not found", "USER_NOT_FOUND");
  }
  return data.user.app_metadata || {};
}

function updateAppMetadata(userId, mutate) {
  return runSerial(`app-metadata:${userId}`, async () => {
    const current = await getAppMetadata(userId);
    const next = mutate(current);
    if (next === null || next === undefined) return current;
    const { error } = await adminUpdateUser(userId, { app_metadata: next });
    if (error) throw dbError("auth.admin.updateUserById(app_metadata)", error);
    return next;
  });
}

// ============================================================
// STRIPE — HELPERS
// ============================================================
function requireStripe() {
  if (!stripe) throw new HttpError(500, "Stripe is not configured");
}
const isStripeMissing = (error) => error?.code === "resource_missing";

async function getStripeCustomerId(user, { create = false } = {}) {
  const trusted = user.app_metadata?.stripe_customer_id;
  if (trusted) return trusted;
  const legacy = user.user_metadata?.stripe_customer_id;
  if (legacy) {
    try {
      const customer = await stripe.customers.retrieve(legacy);
      if (
        customer &&
        !customer.deleted &&
        customer.metadata?.supabase_user_id === user.id
      ) {
        try {
          await updateAppMetadata(user.id, (current) => ({
            ...current,
            stripe_customer_id: legacy,
          }));
        } catch (saveError) {
          console.error(
            "Legacy Stripe customer migration not saved:",
            saveError.message
          );
        }
        return legacy;
      }
    } catch (error) {
      console.warn("Legacy Stripe customer check failed:", error.message);
    }
  }
  if (!create) return null;
  return withLock(`stripe-customer:${user.id}`, async () => {
    const fresh = await getAppMetadata(user.id);
    if (fresh.stripe_customer_id) return fresh.stripe_customer_id;
    let customerId = null;
    try {
      const found = await stripe.customers.search({
        query: `metadata['supabase_user_id']:'${user.id}'`,
        limit: 1,
      });
      customerId = found.data[0]?.id || null;
    } catch (searchError) {
      console.warn("Stripe customer search failed:", searchError.message);
    }
    if (!customerId) {
      const customer = await stripe.customers.create({
        email: user.email,
        metadata: { supabase_user_id: user.id },
      });
      customerId = customer.id;
    }
    try {
      await updateAppMetadata(user.id, (current) => ({
        ...current,
        stripe_customer_id: customerId,
      }));
    } catch (saveError) {
      console.error(
        `Stripe customer ${customerId} exists but could not be saved for user ${user.id}:`,
        saveError.message
      );
      throw saveError;
    }
    return customerId;
  });
}

async function resolveUserIdFromCustomer(customerId) {
  if (!customerId) return null;
  const id = typeof customerId === "string" ? customerId : customerId.id;
  try {
    const customer = await stripe.customers.retrieve(id);
    if (customer && !customer.deleted) {
      return customer.metadata?.supabase_user_id || null;
    }
    return null;
  } catch (error) {
    if (isStripeMissing(error)) return null;
    throw error;
  }
}

function subscriptionSnapshot(subscription) {
  const price = subscription.items?.data?.[0]?.price;
  return {
    id: subscription.id,
    status: subscription.status,
    price_id: price?.id || null,
    product_id: price?.product || null,
    ...planDetails(price?.id, subscription.metadata?.plan),
    current_period_end: subscription.current_period_end,
    cancel_at_period_end: subscription.cancel_at_period_end,
    customer_id:
      typeof subscription.customer === "string"
        ? subscription.customer
        : subscription.customer?.id || null,
  };
}

// Connection entitlements are checked on the server as well as in the UI.
// Existing accounts may always reconnect; only adding a new account consumes a slot.
const CHANNEL_ACCOUNT_TABLES = {
  tiktok: "tiktok_accounts",
  pinterest: "pinterest_accounts",
  youtube: "youtube_accounts",
  instagram: "instagram_accounts",
  threads: "threads_accounts",
  facebook: "social_accounts",
  linkedin: "social_accounts",
  x: "social_accounts",
  bluesky: "social_accounts",
  mastodon: "social_accounts",
};

async function assertChannelConnectionAllowed(user, provider) {
  const targetTable = CHANNEL_ACCOUNT_TABLES[provider];
  if (!targetTable) return;

  // Read trusted app_metadata from Auth instead of relying on a potentially stale JWT.
  const metadata = await getAppMetadata(user.id);
  const subscription = metadata.subscription || {};
  const isActive = ["active", "trialing"].includes(String(subscription.status || ""));
  const planKey = isActive
    ? planDetails(
        subscription.price_id,
        subscription.plan_key || subscription.plan
      ).plan
    : null;
  const maxChannels =
    planKey === "pro" || planKey === "enterprise"
      ? Object.keys(CHANNEL_ACCOUNT_TABLES).length
      : 3;

  const results = await Promise.all(
    Object.entries(CHANNEL_ACCOUNT_TABLES).map(async ([key, table]) => {
      let query = supabaseAdmin
        .from(table)
        .select("user_id", { count: "exact", head: true })
        .eq("user_id", user.id);
      if (table === "social_accounts") query = query.eq("provider", key);
      const { count, error } = await query;
      if (error) throw dbError(`${table} channel entitlement check`, error);
      return { key, count: Number(count || 0) };
    })
  );

  const currentCount = results.reduce((total, item) => total + item.count, 0);
  const targetCount = results.find((item) => item.key === provider)?.count || 0;
  if (targetCount > 0) return;

  if (currentCount >= maxChannels) {
    const planName = planKey ? PLAN_NAMES[planKey] : "Free";
    throw new HttpError(
      403,
      `Your ${planName} plan allows up to ${maxChannels} connected channels. Upgrade your plan to connect more.`,
      "CHANNEL_LIMIT_REACHED"
    );
  }
}

const TERMINAL_SUBSCRIPTION_STATUSES = new Set([
  "canceled",
  "incomplete_expired",
]);

async function syncSubscriptionToUser(
  userId,
  subscription,
  { eventCreated = 0, overrides = {} } = {}
) {
  const snapshot = { ...subscriptionSnapshot(subscription), ...overrides };
  let written = false;
  await updateAppMetadata(userId, (current) => {
    const lastEventAt = Number(current.subscription_event_at || 0);
    if (eventCreated && eventCreated < lastEventAt) return null;
    const stored = current.subscription;
    if (
      stored?.id &&
      stored.id !== snapshot.id &&
      !TERMINAL_SUBSCRIPTION_STATUSES.has(stored.status) &&
      TERMINAL_SUBSCRIPTION_STATUSES.has(snapshot.status)
    ) {
      return null;
    }
    written = true;
    return {
      ...current,
      subscription: snapshot,
      subscription_event_at: Math.max(lastEventAt, eventCreated || 0),
    };
  });
  return written;
}

async function retrieveSubscription(subscriptionId, fallback) {
  try {
    return await stripe.subscriptions.retrieve(subscriptionId);
  } catch (error) {
    if (isStripeMissing(error) && fallback) return fallback;
    throw error;
  }
}

const idOf = (value) =>
  typeof value === "string" ? value : value?.id || null;

// Stripe API versions from 2025-03-31 (Basil) moved the subscription
// reference on Invoice from invoice.subscription to invoice.parent.
// Keep the legacy fallback so older webhook destinations still work.
function subscriptionIdFromInvoice(invoice) {
  const parentSubscription =
    invoice?.parent?.type === "subscription_details"
      ? invoice.parent.subscription_details?.subscription
      : invoice?.parent?.subscription_details?.subscription;
  return idOf(parentSubscription) || idOf(invoice?.subscription);
}

async function processStripeEvent(event) {
  const eventCreated = Number(event.created) || 0;
  try {
    switch (event.type) {
      case "checkout.session.completed": {
        const session = event.data.object;
        const subscriptionId = idOf(session.subscription);
        if (session.mode !== "subscription" || !subscriptionId) break;
        const userId =
          session.client_reference_id ||
          (await resolveUserIdFromCustomer(session.customer));
        if (userId) {
          const subscription = await retrieveSubscription(subscriptionId);
          await syncSubscriptionToUser(userId, subscription, { eventCreated });
        }
        break;
      }
      case "customer.subscription.created":
      case "customer.subscription.updated":
      case "customer.subscription.deleted": {
        const payload = event.data.object;
        const userId = await resolveUserIdFromCustomer(payload.customer);
        if (userId) {
          const subscription = await retrieveSubscription(payload.id, payload);
          await syncSubscriptionToUser(userId, subscription, { eventCreated });
        }
        break;
      }
      case "invoice.payment_failed": {
        const invoice = event.data.object;
        const subscriptionId = subscriptionIdFromInvoice(invoice);
        if (!subscriptionId) break;
        const userId = await resolveUserIdFromCustomer(invoice.customer);
        if (!userId) break;
        const [freshInvoice, subscription] = await Promise.all([
          stripe.invoices.retrieve(invoice.id),
          stripe.subscriptions.retrieve(subscriptionId),
        ]);
        const stillUnpaid = freshInvoice.status === "open";
        const liveStatus = subscription.status;
        await syncSubscriptionToUser(userId, subscription, {
          eventCreated,
          overrides:
            stillUnpaid && (liveStatus === "active" || liveStatus === "trialing")
              ? { status: "past_due" }
              : {},
        });
        break;
      }
      case "invoice.paid":
      case "invoice.payment_succeeded": {
        const invoice = event.data.object;
        const subscriptionId = subscriptionIdFromInvoice(invoice);
        if (!subscriptionId) break;
        const userId = await resolveUserIdFromCustomer(invoice.customer);
        if (!userId) break;
        const subscription = await retrieveSubscription(subscriptionId);
        await syncSubscriptionToUser(userId, subscription, { eventCreated });
        break;
      }
      default:
        break;
    }
  } catch (error) {
    if (error instanceof HttpError && error.code === "USER_NOT_FOUND") {
      console.warn(
        `[stripe:webhook] ${event.id} (${event.type}) ignoré : utilisateur introuvable`
      );
      return;
    }
    throw error;
  }
}

// ============================================================
// STATE OAUTH SIGNÉ
// ============================================================
function hmac(value) {
  return crypto
    .createHmac("sha256", OAUTH_STATE_SECRET)
    .update(value)
    .digest("hex");
}

function createOAuthState(provider, userId) {
  const context = workspaceRequestContext.getStore();
  const workspaceId = context?.userId === userId ? context.workspaceId || "" : "";
  const payload = [
    provider,
    userId,
    Date.now() + 10 * 60 * 1000,
    crypto.randomBytes(8).toString("hex"),
    workspaceId,
  ].join(".");
  return Buffer.from(payload + "." + hmac(payload)).toString("base64url");
}

function checkOAuthState(provider, state, userId) {
  if (!state) return "missing_state";
  try {
    const decoded = Buffer.from(String(state), "base64url").toString("utf-8");
    const lastDot = decoded.lastIndexOf(".");
    if (lastDot === -1) return "malformed_state";
    const payload = decoded.slice(0, lastDot);
    const signature = decoded.slice(lastDot + 1);
    const a = Buffer.from(signature);
    const b = Buffer.from(hmac(payload));
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return "bad_signature";
    }
    const [stateProvider, stateUserId, expiresAt, _nonce, workspaceId] = payload.split(".");
    if (stateProvider !== provider) return "wrong_provider";
    if (stateUserId !== userId) return "wrong_user";
    if (!(Number(expiresAt) > Date.now())) return "expired";
    const context = workspaceRequestContext.getStore();
    if (context) {
      if (context.userId && context.userId !== userId) return "wrong_user";
      if (context.workspaceId && workspaceId && context.workspaceId !== workspaceId) return "workspace_mismatch";
      context.userId = userId;
      context.workspaceId = workspaceId || context.workspaceId || null;
    }
    return null;
  } catch {
    return "malformed_state";
  }
}

// ------------------------------------------------------------
// Variante de checkOAuthState qui ne compare PAS au userId fourni :
// elle EXTRAIT le userId du state, pour les callbacks OAuth qui
// arrivent directement dans le navigateur (redirect, sans Bearer).
// ------------------------------------------------------------
function extractOAuthState(provider, state) {
  if (!state || typeof state !== "string") return { error: "missing_state" };
  if (state.length > 2048) return { error: "state_too_long" };
  try {
    const decoded = Buffer.from(state, "base64url").toString("utf-8");
    const lastDot = decoded.lastIndexOf(".");
    if (lastDot === -1) return { error: "malformed_state" };
    const payload = decoded.slice(0, lastDot);
    const signature = decoded.slice(lastDot + 1);
    const a = Buffer.from(signature);
    const b = Buffer.from(hmac(payload));
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return { error: "bad_signature" };
    }
    const [stateProvider, stateUserId, expiresAt, _nonce, workspaceId] = payload.split(".");
    if (stateProvider !== provider) return { error: "wrong_provider" };
    if (!(Number(expiresAt) > Date.now())) return { error: "expired" };
    if (!stateUserId) return { error: "missing_user" };
    const context = workspaceRequestContext.getStore();
    if (context) {
      context.userId = stateUserId;
      context.workspaceId = workspaceId || null;
    }
    return { userId: stateUserId, workspaceId: workspaceId || null };
  } catch {
    return { error: "malformed_state" };
  }
}

function assertValidOAuthCallback(provider, body, userId) {
  const code = String(body.code || "");
  let reason = null;
  if (!code) reason = "missing_code";
  else if (code.length > 2048) reason = "code_too_long";
  else reason = checkOAuthState(provider, body.state, userId);
  if (reason) {
    console.warn(`[oauth:${provider}] callback rejeté (${reason})`);
    throw new HttpError(400, "Invalid or expired state", "OAUTH_STATE_INVALID");
  }
  return code;
}

// ============================================================
// TOKENS OAUTH — LECTURE / ÉCRITURE
// ============================================================
async function workspaceIdForUser(userId) {
  const context = workspaceRequestContext.getStore();
  if (context?.userId === userId && context.workspaceId) return context.workspaceId;
  return personalWorkspaceId(userId);
}

async function selectTokenRow(table, userId) {
  const workspaceId = await workspaceIdForUser(userId);
  const { data, error } = await supabaseAdmin
    .from(table)
    .select("*")
    .eq("workspace_id", workspaceId)
    .maybeSingle();
  if (error) throw dbError(table + " select", error);
  return decryptTokenRow(data);
}

function isTokenFresh(account) {
  return Boolean(
    account?.access_token &&
    new Date(account.access_expires_at).getTime() > Date.now() + 60_000
  );
}

const isPast = (value) => new Date(value).getTime() <= Date.now();

async function updateTokensIfUnchanged(table, userId, account, row) {
  const workspaceId = account.workspace_id || await workspaceIdForUser(userId);
  let query = supabaseAdmin.from(table).update(row).eq("workspace_id", workspaceId);
  query = account.updated_at
    ? query.eq("updated_at", account.updated_at)
    : query.is("updated_at", null);
  const { data, error } = await query.select("user_id");
  if (error) throw dbError(table + " update", error);
  return Array.isArray(data) && data.length > 0;
}

const iso = (ms) => new Date(ms).toISOString();

// ============================================================
// TIKTOK — APPEL API
// ============================================================
const TIKTOK_FRIENDLY_ERRORS = {
  unaudited_client_can_only_post_to_private_accounts:
    "Mode sandbox : TikTok n'accepte que des posts privés (SELF_ONLY) tant que l'app n'est pas auditée.",
  url_ownership_unverified:
    "TikTok could not verify the media URL prefix. Check PUBLIC_API_URL.",
  spam_risk_too_many_posts: "TikTok daily posting limit reached.",
  spam_risk_user_banned_from_posting: "This TikTok account cannot post right now.",
  reached_active_user_cap: "TikTok daily user cap reached for this app.",
  app_version_check_failed:
    "Please update your TikTok app to the latest version to use this feature.",
  access_denied:
    "Connection refused by TikTok. In sandbox mode, add the TikTok account as a Sandbox tester.",
};

async function tiktokApi(pathname, { method = "POST", token, json, form } = {}) {
  const headers = {};
  let body;
  if (token) headers.Authorization = `Bearer ${token}`;
  if (form) {
    headers["Content-Type"] = "application/x-www-form-urlencoded";
    body = new URLSearchParams(form).toString();
  } else if (json) {
    headers["Content-Type"] = "application/json; charset=UTF-8";
    body = JSON.stringify(json);
  }
  let result;
  try {
    result = await fetchJson(`${TIKTOK_API}${pathname}`, { method, headers, body }, 20_000);
  } catch (error) {
    throw upstreamError("TikTok", error);
  }
  const { response, data } = result;
  if (typeof data.error === "string") {
    throw new HttpError(400, data.error_description || data.error, data.error);
  }
  if (data.error?.code && data.error.code !== "ok") {
    throw new HttpError(
      400,
      TIKTOK_FRIENDLY_ERRORS[data.error.code] || data.error.message || data.error.code,
      data.error.code
    );
  }
  if (!response.ok) {
    throw new HttpError(upstreamStatus(response.status), `TikTok error (HTTP ${response.status})`, "TIKTOK_UPSTREAM");
  }
  return data;
}

// ============================================================
// TIKTOK — TOKENS
// ============================================================
const TIKTOK_PROFILE_REFRESH_MS = 30 * 60 * 1000;
const TIKTOK_PROFILE_MIN_INTERVAL_MS = 10 * 1000;
const TIKTOK_PROFILE_TRANSIENT_RETRY_MS = 30 * 1000;
const TIKTOK_PROFILE_DEAD_RETRY_MS = 5 * 60 * 1000;
const tiktokProfileRefreshedAt = new Map();
const tiktokProfileRetryAt = new Map();

function clearTikTokProfileThrottle(userId) {
  tiktokProfileRefreshedAt.delete(userId);
  tiktokProfileRetryAt.delete(userId);
}

function buildTikTokTokenRow(t) {
  const now = Date.now();
  const accessTtl = Number(t.expires_in) || 24 * 60 * 60;
  const row = {
    access_token: encryptSecret(t.access_token),
    access_expires_at: iso(now + accessTtl * 1000),
    updated_at: new Date().toISOString(),
  };
  if (t.open_id) row.open_id = t.open_id;
  if (t.refresh_token) row.refresh_token = encryptSecret(t.refresh_token);
  const refreshTtl = Number(t.refresh_expires_in);
  if (Number.isFinite(refreshTtl) && refreshTtl > 0) {
    row.refresh_expires_at = iso(now + refreshTtl * 1000);
  }
  if (t.scope) row.scope = t.scope;
  return row;
}

async function saveTikTokTokens(userId, t, extra = {}) {
  const { error } = await supabaseAdmin.from("tiktok_accounts").upsert(
    { user_id: userId, workspace_id: await workspaceIdForUser(userId), ...buildTikTokTokenRow(t), ...extra },
    { onConflict: "workspace_id" }
  );
  if (error) throw new Error(error.message);
  clearTikTokProfileThrottle(userId);
}

async function getTikTokAccount(userId) {
  return selectTokenRow("tiktok_accounts", userId);
}

async function getValidTikTokToken(userId) {
  const notConnected = () =>
    new HttpError(400, "TikTok account not connected", "TIKTOK_NOT_CONNECTED");
  const first = await getTikTokAccount(userId);
  if (!first) throw notConnected();
  if (isTokenFresh(first)) return first.access_token;
  return withLock(`tiktok-refresh:${userId}`, async () => {
    for (let attempt = 0; attempt < 2; attempt++) {
      const account = await getTikTokAccount(userId);
      if (!account) throw notConnected();
      if (isTokenFresh(account)) return account.access_token;
      if (!account.refresh_token || isPast(account.refresh_expires_at)) {
        throw reconnectError("TikTok", "TIKTOK_REFRESH_EXPIRED");
      }
      let refreshed;
      try {
        refreshed = await tiktokApi("/v2/oauth/token/", {
          form: {
            client_key: TIKTOK_CLIENT_KEY,
            client_secret: TIKTOK_CLIENT_SECRET,
            grant_type: "refresh_token",
            refresh_token: account.refresh_token,
          },
        });
      } catch (error) {
        if (error instanceof HttpError && error.code === "invalid_grant") {
          throw reconnectError("TikTok", "TIKTOK_REFRESH_EXPIRED");
        }
        throw error;
      }
      if (!refreshed?.access_token) {
        throw new HttpError(502, "TikTok returned an invalid token response", "TIKTOK_BAD_TOKEN_RESPONSE");
      }
      const applied = await updateTokensIfUnchanged(
        "tiktok_accounts",
        userId,
        account,
        buildTikTokTokenRow(refreshed)
      );
      if (applied) return refreshed.access_token;
    }
    throw new HttpError(409, "TikTok account changed during token refresh, please retry", "TIKTOK_REFRESH_CONFLICT");
  });
}

async function refreshTikTokProfile(userId, { force = false } = {}) {
  const lockKey = `tiktok-profile:${userId}:${force ? "force" : "normal"}`;
  return withLock(lockKey, async () => {
    const account = await getTikTokAccount(userId);
    if (!account) return { account: null, needsReconnect: false };
    const now = Date.now();
    const retryAt = tiktokProfileRetryAt.get(userId) || 0;
    if (now < retryAt) return { account, needsReconnect: false };
    const last = tiktokProfileRefreshedAt.get(userId) || 0;
    if (!force && now - last < TIKTOK_PROFILE_REFRESH_MS) {
      return { account, needsReconnect: false };
    }
    if (tiktokProfileRefreshedAt.size > 10_000) {
      tiktokProfileRefreshedAt.delete(tiktokProfileRefreshedAt.keys().next().value);
    }
    if (tiktokProfileRetryAt.size > 10_000) {
      tiktokProfileRetryAt.delete(tiktokProfileRetryAt.keys().next().value);
    }
    try {
      const accessToken = await getValidTikTokToken(userId);
      const info = await tiktokApi(
        "/v2/user/info/?fields=open_id,avatar_url,display_name",
        { method: "GET", token: accessToken }
      );
      const profile = info.data?.user;
      if (!profile?.avatar_url || !/^https:\/\//i.test(profile.avatar_url)) {
        tiktokProfileRefreshedAt.set(userId, now);
        tiktokProfileRetryAt.set(userId, now + TIKTOK_PROFILE_MIN_INTERVAL_MS);
        return { account, needsReconnect: false };
      }
      const displayName = profile.display_name || account.display_name;
      const { error } = await supabaseAdmin
        .from("tiktok_accounts")
        .update({ avatar_url: profile.avatar_url, display_name: displayName })
        .eq("workspace_id", await workspaceIdForUser(userId));
      if (error) {
        tiktokProfileRetryAt.set(userId, now + TIKTOK_PROFILE_TRANSIENT_RETRY_MS);
        return { account, needsReconnect: false };
      }
      tiktokProfileRefreshedAt.set(userId, now);
      tiktokProfileRetryAt.set(userId, now + TIKTOK_PROFILE_MIN_INTERVAL_MS);
      return {
        account: { ...account, avatar_url: profile.avatar_url, display_name: displayName },
        needsReconnect: false,
      };
    } catch (error) {
      if (
        error instanceof HttpError &&
        (error.code === "TIKTOK_REFRESH_EXPIRED" || error.code === "TIKTOK_NOT_CONNECTED")
      ) {
        tiktokProfileRetryAt.set(userId, now + TIKTOK_PROFILE_DEAD_RETRY_MS);
        return { account, needsReconnect: true };
      }
      tiktokProfileRetryAt.set(userId, now + TIKTOK_PROFILE_TRANSIENT_RETRY_MS);
      return { account, needsReconnect: false };
    }
  });
}

// ============================================================
// TIKTOK — UPLOAD
// ============================================================
function computeChunking(size) {
  const MB = 1024 * 1024;
  if (size <= 64 * MB) return { chunkSize: size, totalChunks: 1 };
  const chunkSize = 10 * MB;
  return { chunkSize, totalChunks: Math.ceil(size / chunkSize) };
}

async function putChunk(uploadUrl, part, mimeType, start, end, total) {
  const MAX_ATTEMPTS = 3;
  let lastError;
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
    try {
      const { response } = await fetchJson(
        uploadUrl,
        {
          method: "PUT",
          headers: {
            "Content-Type": mimeType,
            "Content-Range": `bytes ${start}-${end}/${total}`,
          },
          body: part,
        },
        120_000
      );
      if (response.ok || response.status === 206) return;
      if (response.status >= 400 && response.status < 500 && response.status !== 429) {
        throw new HttpError(502, `TikTok upload rejected (HTTP ${response.status})`, "TIKTOK_UPLOAD_REJECTED");
      }
      lastError = new Error(`HTTP ${response.status}`);
    } catch (error) {
      if (error instanceof HttpError && error.code === "TIKTOK_UPLOAD_REJECTED") throw error;
      lastError = error;
    }
    if (attempt < MAX_ATTEMPTS) await delay(attempt * 1000);
  }
  throw new HttpError(502, "TikTok upload failed, please retry", "TIKTOK_UPLOAD_FAILED");
}

async function uploadVideoToTikTok(uploadUrl, buffer, mimeType, chunking) {
  const { chunkSize, totalChunks } = chunking;
  for (let i = 0; i < totalChunks; i++) {
    const start = i * chunkSize;
    const end = i === totalChunks - 1 ? buffer.length - 1 : start + chunkSize - 1;
    const part = buffer.subarray(start, end + 1);
    await putChunk(uploadUrl, part, mimeType, start, end, buffer.length);
  }
}

// ============================================================
// TIKTOK — MODES / PRIVACY
// ============================================================
function resolvePrivacy(requested) {
  if (TIKTOK_SANDBOX || TIKTOK_FORCE_DRAFT) return "SELF_ONLY";
  const value = String(requested || "SELF_ONLY");
  return TIKTOK_PRIVACY_LEVELS.has(value) ? value : "SELF_ONLY";
}

function resolveVideoMode(requested) {
  if (TIKTOK_SANDBOX || TIKTOK_FORCE_DRAFT) return "draft";
  return requested === "draft" ? "draft" : "direct";
}

function brandFlags(fields, privacy) {
  const content = toBool(fields.brand_content_toggle);
  const organic = toBool(fields.brand_organic_toggle);
  if ((content || organic) && privacy === "SELF_ONLY") {
    throw new HttpError(
      400,
      "Branded content visibility cannot be set to private" +
        (TIKTOK_SANDBOX ? " (mode sandbox : SELF_ONLY forcé)" : ""),
      "BRANDED_CONTENT_PRIVATE"
    );
  }
  return content || organic
    ? { brand_content_toggle: content, brand_organic_toggle: organic }
    : {};
}

function buildPostInfo(fields) {
  const privacy = resolvePrivacy(fields.privacy_level);
  return {
    title: String(fields.title || "").slice(0, 2200),
    privacy_level: privacy,
    disable_comment: toBool(fields.disable_comment),
    disable_duet: toBool(fields.disable_duet),
    disable_stitch: toBool(fields.disable_stitch),
    ...brandFlags(fields, privacy),
  };
}

async function initTikTokPublish(accessToken, mode, postInfoFields, sourceInfo) {
  return mode === "draft"
    ? tiktokApi("/v2/post/publish/inbox/video/init/", {
        token: accessToken,
        json: { source_info: sourceInfo },
      })
    : tiktokApi("/v2/post/publish/video/init/", {
        token: accessToken,
        json: { post_info: buildPostInfo(postInfoFields), source_info: sourceInfo },
      });
}

const TIKTOK_PUBLISH_ID_PATTERN = /^[\w.:~-]+$/;
const TIKTOK_PUBLISH_ID_MAX = 64;
function isValidTikTokPublishId(value) {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= TIKTOK_PUBLISH_ID_MAX &&
    TIKTOK_PUBLISH_ID_PATTERN.test(value)
  );
}

// ============================================================
// TIKTOK — PHOTOS
// ============================================================
async function ensureTikTokMediaBucket() {
  const { error } = await supabaseAdmin.storage.createBucket(TIKTOK_MEDIA_BUCKET, { public: false });
  if (error && !/already exists|duplicate/i.test(error.message || "")) {
    console.warn("TikTok media bucket:", error.message);
  }
}

async function ensurePostMediaBucket() {
  const { error } = await supabaseAdmin.storage.createBucket(POST_MEDIA_BUCKET, { public: true });
  if (error && !/already exists|duplicate/i.test(error.message || "")) {
    console.warn("Post media bucket:", error.message);
  }
}

async function listStorageEntriesRecursively(bucket, prefix, depth = 0) {
  if (depth > 8) throw new Error(`Storage folder depth exceeded for ${bucket}`);
  const entries = [];
  let offset = 0;
  const pageSize = 100;
  while (true) {
    const { data, error } = await supabaseAdmin.storage
      .from(bucket)
      .list(prefix, { limit: pageSize, offset });
    if (error) throw dbError(`storage.${bucket}.list`, error);
    const page = Array.isArray(data) ? data : [];
    for (const item of page) {
      if (!item?.name) continue;
      const path = prefix ? `${prefix}/${item.name}` : item.name;
      if (item.id) {
        entries.push({ path, created_at: item.created_at ?? null });
      } else {
        entries.push(...await listStorageEntriesRecursively(bucket, path, depth + 1));
      }
    }
    if (page.length < pageSize) break;
    offset += pageSize;
  }
  return entries;
}

async function removeUserStoragePrefix(bucket, userId) {
  const entries = await listStorageEntriesRecursively(bucket, userId);
  const paths = entries.map((entry) => entry.path);
  for (let offset = 0; offset < paths.length; offset += 100) {
    const { error } = await supabaseAdmin.storage
      .from(bucket)
      .remove(paths.slice(offset, offset + 100));
    if (error) throw dbError(`storage.${bucket}.remove`, error);
  }
  return paths.length;
}

async function sweepTikTokMedia() {
  try {
    const entries = await listStorageEntriesRecursively(TIKTOK_MEDIA_BUCKET, "");
    const cutoff = Date.now() - TIKTOK_MEDIA_TTL_MS;
    const stale = entries
      .filter((entry) =>
        /(?:^|\/)[a-f0-9]{32}\.(?:jpg|webp)$/.test(entry.path) &&
        entry.created_at &&
        new Date(entry.created_at).getTime() < cutoff
      )
      .map((entry) => entry.path);
    for (let offset = 0; offset < stale.length; offset += 100) {
      const { error } = await supabaseAdmin.storage
        .from(TIKTOK_MEDIA_BUCKET)
        .remove(stale.slice(offset, offset + 100));
      if (error) throw error;
    }
  } catch (error) {
    console.warn("TikTok media sweep failed:", error?.message || error);
  }
}

async function removeTikTokPhotos(names) {
  try {
    await supabaseAdmin.storage.from(TIKTOK_MEDIA_BUCKET).remove(names);
  } catch {
    // balayage périodique
  }
}

async function storeTikTokPhotos(photos, userId) {
  const names = photos.map(
    (photo) =>
      `${userId}/${crypto.randomBytes(16).toString("hex")}.${
        photo.type === "image/webp" ? "webp" : "jpg"
      }`
  );
  try {
    const BATCH = 6;
    for (let i = 0; i < photos.length; i += BATCH) {
      await Promise.all(
        photos.slice(i, i + BATCH).map(async (photo, offset) => {
          const { error } = await supabaseAdmin.storage
            .from(TIKTOK_MEDIA_BUCKET)
            .upload(names[i + offset], photo.buffer, {
              contentType: photo.type,
              cacheControl: "3600",
              upsert: false,
            });
          if (error) throw error;
        })
      );
    }
  } catch (error) {
    await removeTikTokPhotos(names);
    throw error;
  }
  return names;
}

async function serveTikTokMedia(req, res, storagePath) {
  const fileName = storagePath.split("/").pop() || "media.jpg";
  if (req.method === "HEAD") {
    res.writeHead(200, {
      "Content-Type": fileName.endsWith(".webp") ? "image/webp" : "image/jpeg",
      "Content-Disposition": "inline",
      "Accept-Ranges": "none",
      "Cache-Control": "public, max-age=3600",
    });
    res.end();
    return;
  }
  const { data, error } = await supabaseAdmin.storage.from(TIKTOK_MEDIA_BUCKET).download(storagePath);
  if (error || !data) {
    sendJson(res, 404, { success: false, error: "Not found" });
    return;
  }
  const buffer = Buffer.from(await data.arrayBuffer());
  res.writeHead(200, {
    "Content-Type": fileName.endsWith(".webp") ? "image/webp" : "image/jpeg",
    "Content-Length": buffer.length,
    "Content-Disposition": "inline",
    "Accept-Ranges": "none",
    "Cache-Control": "public, max-age=3600",
  });
  res.end(buffer);
}

async function probePublicPhoto(imageUrl, index = 1, total = 1) {
  const label = total > 1 ? ` (photo ${index}/${total})` : "";
  let status = null;
  let contentType = null;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8_000);
    try {
      const response = await fetch(imageUrl, {
        method: "HEAD",
        signal: controller.signal,
        redirect: "manual",
      });
      status = response.status;
      contentType = response.headers.get("content-type");
    } finally {
      clearTimeout(timer);
    }
  } catch {
    throw new HttpError(502, `The photo URL is not reachable${label}. Check PUBLIC_API_URL.`, "PHOTO_URL_UNREACHABLE");
  }
  const okType = /^image\/(jpeg|webp)/i.test(contentType || "");
  if (status !== 200 || !okType) {
    throw new HttpError(502, `Invalid image${label} (HTTP ${status}, ${contentType || "no content-type"})`, "PHOTO_URL_INVALID");
  }
}

async function probePublicPhotos(imageUrls) {
  if (env("TIKTOK_SKIP_PHOTO_PROBE") === "1") return;
  const BATCH = 6;
  for (let i = 0; i < imageUrls.length; i += BATCH) {
    await Promise.all(
      imageUrls
        .slice(i, i + BATCH)
        .map((url, offset) => probePublicPhoto(url, i + offset + 1, imageUrls.length))
    );
  }
}

function buildPhotoPostInfo(mode, fields) {
  const caption = String(fields.title || "").trim();
  const postInfo = {
    title: caption.slice(0, 90),
    description: caption.slice(0, 4000),
  };
  if (mode !== "draft") {
    const privacy = resolvePrivacy(fields.privacy_level);
    postInfo.privacy_level = privacy;
    postInfo.disable_comment = toBool(fields.disable_comment);
    postInfo.auto_add_music = true;
    Object.assign(postInfo, brandFlags(fields, privacy));
  }
  return postInfo;
}

function resolvePhotoMode(requested) {
  if (TIKTOK_SANDBOX || TIKTOK_FORCE_DRAFT) return "draft";
  return requested === "draft" ? "draft" : "direct";
}

function initTikTokPhotoPublish(accessToken, mode, postInfo, imageUrls, coverIndex) {
  const payload = {
    post_info: postInfo,
    source_info: {
      source: "PULL_FROM_URL",
      photo_cover_index: coverIndex,
      photo_images: imageUrls,
    },
    post_mode: mode === "draft" ? "MEDIA_UPLOAD" : "DIRECT_POST",
    media_type: "PHOTO",
  };
  return tiktokApi("/v2/post/publish/content/init/", {
    token: accessToken,
    json: payload,
  });
}

// ============================================================
// PINTEREST
// ============================================================
async function pinterestApi(
  pathname,
  { method = "GET", base = PINTEREST_API_BASE, token, basic = false, form, json } = {}
) {
  const headers = { Accept: "application/json" };
  let body;
  if (basic) {
    headers.Authorization = `Basic ${Buffer.from(`${PINTEREST_APP_ID}:${PINTEREST_APP_SECRET}`).toString("base64")}`;
  } else if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  if (form) {
    headers["Content-Type"] = "application/x-www-form-urlencoded";
    body = new URLSearchParams(form).toString();
  } else if (json) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(json);
  }
  let result;
  try {
    result = await fetchJson(`${base}${pathname}`, { method, headers, body }, 20_000);
  } catch (error) {
    throw upstreamError("Pinterest", error);
  }
  const { response, data } = result;
  if (!response.ok) {
    const error = new HttpError(
      upstreamStatus(response.status),
      data.message ||
        data.error_description ||
        (typeof data.error === "string" ? data.error : "") ||
        `Pinterest error (HTTP ${response.status})`,
      data.code !== undefined ? String(data.code) : undefined
    );
    error.upstreamStatus = response.status;
    throw error;
  }
  return data;
}

function buildPinterestTokenRow(t, { replaceRefresh = false } = {}) {
  const now = Date.now();
  const accessTtl = Number(t.expires_in) || 30 * 24 * 60 * 60;
  const row = {
    access_token: encryptSecret(t.access_token),
    access_expires_at: iso(now + accessTtl * 1000),
    updated_at: new Date().toISOString(),
  };
  if (t.refresh_token) row.refresh_token = encryptSecret(t.refresh_token);
  else if (replaceRefresh) row.refresh_token = null;
  const refreshTtl = Number(t.refresh_token_expires_in);
  if (Number.isFinite(refreshTtl) && refreshTtl > 0) {
    row.refresh_expires_at = iso(now + refreshTtl * 1000);
  } else if (replaceRefresh) {
    row.refresh_expires_at = iso(now + 365 * 24 * 60 * 60 * 1000);
  }
  if (t.scope) row.scope = t.scope;
  else if (replaceRefresh) row.scope = null;
  return row;
}

async function savePinterestTokens(userId, t, extra = {}) {
  const { error } = await supabaseAdmin.from("pinterest_accounts").upsert(
    {
      user_id: userId,
      workspace_id: await workspaceIdForUser(userId),
      ...buildPinterestTokenRow(t, { replaceRefresh: true }),
      api_env: PINTEREST_ENVIRONMENT,
      ...extra,
    },
    { onConflict: "workspace_id" }
  );
  if (error) throw dbError("pinterest_accounts upsert", error);
}

async function getPinterestAccount(userId) {
  return selectTokenRow("pinterest_accounts", userId);
}

const pinterestAccountMatchesEnv = (account) =>
  Boolean(account) && account.api_env === PINTEREST_ENVIRONMENT;

const isPinterestInvalidGrant = (error) =>
  error instanceof HttpError &&
  (error.upstreamStatus === 400 ||
    error.upstreamStatus === 401 ||
    error.code === "invalid_grant");

async function getValidPinterestToken(userId) {
  const load = async () => {
    const account = await getPinterestAccount(userId);
    if (!account) throw new HttpError(400, "Pinterest account not connected", "PINTEREST_NOT_CONNECTED");
    if (!pinterestAccountMatchesEnv(account)) throw reconnectError("Pinterest", "PINTEREST_ENV_MISMATCH");
    return account;
  };
  const first = await load();
  if (isTokenFresh(first)) return first.access_token;
  return withLock(`pinterest-refresh:${userId}`, async () => {
    for (let attempt = 0; attempt < 2; attempt++) {
      const account = await load();
      if (isTokenFresh(account)) return account.access_token;
      if (!account.refresh_token || isPast(account.refresh_expires_at)) {
        throw reconnectError("Pinterest", "PINTEREST_REFRESH_EXPIRED");
      }
      let refreshed;
      try {
        refreshed = await pinterestApi("/oauth/token", {
          method: "POST",
          base: PINTEREST_OAUTH_BASE,
          basic: true,
          form: {
            grant_type: "refresh_token",
            refresh_token: account.refresh_token,
          },
        });
      } catch (error) {
        if (isPinterestInvalidGrant(error)) throw reconnectError("Pinterest", "PINTEREST_REFRESH_EXPIRED");
        throw error;
      }
      if (!refreshed?.access_token) {
        throw new HttpError(502, "Pinterest returned an invalid token response", "PINTEREST_BAD_TOKEN_RESPONSE");
      }
      const applied = await updateTokensIfUnchanged(
        "pinterest_accounts",
        userId,
        account,
        buildPinterestTokenRow(refreshed)
      );
      if (applied) return refreshed.access_token;
    }
    throw new HttpError(409, "Pinterest account changed during token refresh, please retry", "PINTEREST_REFRESH_CONFLICT");
  });
}

// ============================================================
// YOUTUBE
// ============================================================
async function googleRequest(requestUrl, { method = "GET", token, form, json } = {}) {
  const headers = { Accept: "application/json" };
  let body;
  if (token) headers.Authorization = `Bearer ${token}`;
  if (form) {
    headers["Content-Type"] = "application/x-www-form-urlencoded";
    body = new URLSearchParams(form).toString();
  } else if (json) {
    headers["Content-Type"] = "application/json; charset=UTF-8";
    body = JSON.stringify(json);
  }
  let result;
  try {
    result = await fetchJson(requestUrl, { method, headers, body }, 20_000);
  } catch (error) {
    throw upstreamError("Google", error);
  }
  const { response, data } = result;
  if (!response.ok) {
    const oauthError = typeof data.error === "string" ? data.error : undefined;
    throw new HttpError(
      upstreamStatus(response.status),
      data.error_description || data.error?.message || oauthError || `Google error (HTTP ${response.status})`,
      oauthError
    );
  }
  return data;
}

async function fetchYouTubeChannel(accessToken) {
  const data = await googleRequest(`${YOUTUBE_API_BASE}/channels?part=snippet&mine=true`, { token: accessToken });
  const channel = data.items?.[0];
  if (!channel) return null;
  const thumbnails = channel.snippet?.thumbnails || {};
  return {
    id: channel.id,
    title: channel.snippet?.title || null,
    customUrl: channel.snippet?.customUrl || null,
    avatarUrl: thumbnails.high?.url || thumbnails.medium?.url || thumbnails.default?.url || null,
  };
}

function buildYouTubeTokenRow(t) {
  const now = Date.now();
  const accessTtl = Number(t.expires_in) || 3600;
  const row = {
    access_token: encryptSecret(t.access_token),
    access_expires_at: iso(now + accessTtl * 1000),
    updated_at: new Date().toISOString(),
  };
  if (t.refresh_token) row.refresh_token = encryptSecret(t.refresh_token);
  if (t.scope) row.scope = t.scope;
  if (t.refresh_token_expires_in !== undefined) {
    row.refresh_expires_at = t.refresh_token_expires_in
      ? iso(now + Number(t.refresh_token_expires_in) * 1000)
      : null;
  }
  return row;
}

async function saveYouTubeTokens(userId, t, extra = {}) {
  const { error } = await supabaseAdmin
    .from("youtube_accounts")
    .upsert({ user_id: userId, workspace_id: await workspaceIdForUser(userId), ...buildYouTubeTokenRow(t), ...extra }, { onConflict: "workspace_id" });
  if (error) throw dbError("youtube_accounts upsert", error);
}

async function getYouTubeAccount(userId) {
  return selectTokenRow("youtube_accounts", userId);
}

const youtubeRefreshExpired = (account) =>
  !account.refresh_token ||
  Boolean(account.refresh_expires_at) && isPast(account.refresh_expires_at);

async function getValidYouTubeToken(userId) {
  const load = async () => {
    const account = await getYouTubeAccount(userId);
    if (!account) throw new HttpError(400, "YouTube account not connected", "YOUTUBE_NOT_CONNECTED");
    return account;
  };
  const first = await load();
  if (isTokenFresh(first)) return first.access_token;
  return withLock(`youtube-refresh:${userId}`, async () => {
    for (let attempt = 0; attempt < 2; attempt++) {
      const account = await load();
      if (isTokenFresh(account)) return account.access_token;
      if (youtubeRefreshExpired(account)) throw reconnectError("YouTube", "YOUTUBE_REFRESH_EXPIRED");
      let refreshed;
      try {
        refreshed = await googleRequest(GOOGLE_TOKEN_URL, {
          method: "POST",
          form: {
            client_id: YOUTUBE_CLIENT_ID,
            client_secret: YOUTUBE_CLIENT_SECRET,
            grant_type: "refresh_token",
            refresh_token: account.refresh_token,
          },
        });
      } catch (error) {
        if (error instanceof HttpError && error.code === "invalid_grant") {
          throw reconnectError("YouTube", "YOUTUBE_REFRESH_EXPIRED");
        }
        throw error;
      }
      if (!refreshed?.access_token) {
        throw new HttpError(502, "Google returned an invalid token response", "YOUTUBE_BAD_TOKEN_RESPONSE");
      }
      const applied = await updateTokensIfUnchanged(
        "youtube_accounts",
        userId,
        account,
        buildYouTubeTokenRow(refreshed)
      );
      if (applied) return refreshed.access_token;
    }
    throw new HttpError(409, "YouTube account changed during token refresh, please retry", "YOUTUBE_REFRESH_CONFLICT");
  });
}

const YOUTUBE_FRIENDLY_ERRORS = {
  quotaExceeded: "YouTube daily quota reached for this app. Please try again tomorrow.",
  dailyLimitExceeded: "YouTube daily quota reached for this app. Please try again tomorrow.",
  uploadLimitExceeded: "This YouTube channel has reached its daily upload limit. Please try again later.",
  youtubeSignupRequired: "This Google account has no YouTube channel. Create one on youtube.com, then reconnect.",
  forbidden: "YouTube refused this upload for this channel.",
  invalidTitle: "Invalid YouTube title.",
  invalidDescription: "Invalid YouTube description.",
  invalidTags: "Invalid YouTube tags.",
  invalidPublishAt: "Invalid scheduled date. Pick a date in the future.",
  invalidVideoMetadata: "YouTube rejected the video metadata.",
  mediaBodyRequired: "The video file is empty.",
  videoTooLong: "This video is too long for your YouTube account.",
};

function youtubeApiError(status, data) {
  const reason =
    data?.error?.errors?.[0]?.reason ||
    (typeof data?.error === "string" ? data.error : undefined) ||
    data?.error?.status;
  if (status === 401 || reason === "authError" || reason === "invalid_grant") {
    return reconnectError("YouTube", "YOUTUBE_REFRESH_EXPIRED");
  }
  console.warn("[youtube] erreur Google :", status, JSON.stringify(data?.error || data).slice(0, 400));
  if (reason === "insufficientPermissions") {
    return new HttpError(409, "YouTube permission missing, please reconnect your YouTube account.", "YOUTUBE_SCOPE_MISSING");
  }
  if (reason === "quotaExceeded" || reason === "dailyLimitExceeded") {
    return new HttpError(429, YOUTUBE_FRIENDLY_ERRORS[reason], reason);
  }
  return new HttpError(
    upstreamStatus(status),
    YOUTUBE_FRIENDLY_ERRORS[reason] || data?.error?.message || `YouTube error (HTTP ${status})`,
    reason
  );
}

function parseYouTubeTags(raw) {
  const text = String(raw || "").trim();
  let list = [];
  if (text) {
    try {
      const parsed = JSON.parse(text);
      list = Array.isArray(parsed) ? parsed : [];
    } catch {
      list = text.split(",");
    }
  }
  const tags = [];
  let total = 0;
  for (const item of list) {
    const tag = String(item).replace(/[<>,"]/g, "").trim().slice(0, 100);
    if (!tag || tags.includes(tag)) continue;
    const cost = tag.length + (tag.includes(" ") ? 2 : 0) + 1;
    if (total + cost > 500) break;
    tags.push(tag);
    total += cost;
  }
  return tags;
}

function buildYouTubeMetadata(fields) {
  const title = String(fields.title || "").replace(/[<>]/g, "").trim();
  if (!title) throw new HttpError(400, "A title is required for YouTube videos.", "YOUTUBE_TITLE_REQUIRED");
  if (title.length > YOUTUBE_TITLE_MAX) throw new HttpError(400, `The YouTube title must be at most ${YOUTUBE_TITLE_MAX} characters.`, "YOUTUBE_TITLE_TOO_LONG");
  const description = String(fields.description || "").replace(/[<>]/g, "").trim();
  if (Buffer.byteLength(description, "utf8") > YOUTUBE_DESCRIPTION_MAX_BYTES) {
    throw new HttpError(400, "The YouTube description is too long (max 5,000 characters).", "YOUTUBE_DESCRIPTION_TOO_LONG");
  }
  if (fields.made_for_kids !== "true" && fields.made_for_kids !== "false") {
    throw new HttpError(400, "Tell YouTube if this video is made for kids.", "YOUTUBE_MADE_FOR_KIDS_REQUIRED");
  }
  let privacy = YOUTUBE_PRIVACY_LEVELS.has(fields.privacy_level) ? fields.privacy_level : "private";
  let publishAt = null;
  if (fields.publish_at) {
    const date = new Date(fields.publish_at);
    if (Number.isNaN(date.getTime()) || date.getTime() < Date.now() + 60_000) {
      throw new HttpError(400, "Pick a date and time in the future.", "YOUTUBE_PUBLISH_AT_INVALID");
    }
    publishAt = date.toISOString();
    privacy = "private";
  }
  const tags = parseYouTubeTags(fields.tags);
  const categoryId = /^\d{1,3}$/.test(String(fields.category_id || "")) ? String(fields.category_id) : "22";
  const license = fields.license === "creativeCommon" ? "creativeCommon" : "youtube";
  const notifySubscribers = fields.notify_subscribers !== "false";
  return {
    privacy,
    publishAt,
    notifySubscribers,
    metadata: {
      snippet: { title, description, categoryId, ...(tags.length > 0 ? { tags } : {}) },
      status: {
        privacyStatus: privacy,
        selfDeclaredMadeForKids: fields.made_for_kids === "true",
        embeddable: fields.allow_embedding !== "false",
        license,
        ...(publishAt ? { publishAt } : {}),
      },
    },
  };
}

async function initYouTubeUpload(accessToken, metadata, size, mimeType, notifySubscribers = true) {
  let result;
  try {
    result = await fetchJson(
      `${YOUTUBE_UPLOAD_URL}?uploadType=resumable&part=snippet,status&notifySubscribers=${notifySubscribers}`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${accessToken}`,
          "Content-Type": "application/json; charset=UTF-8",
          "X-Upload-Content-Length": String(size),
          "X-Upload-Content-Type": mimeType,
        },
        body: JSON.stringify(metadata),
      },
      30_000
    );
  } catch (error) {
    throw upstreamError("YouTube", error);
  }
  const { response, data } = result;
  if (!response.ok) throw youtubeApiError(response.status, data);
  const location = response.headers.get("location");
  if (!location || !location.startsWith("https://www.googleapis.com/")) {
    throw new HttpError(502, "YouTube did not return a valid upload URL", "YOUTUBE_NO_UPLOAD_URL");
  }
  return location;
}

async function youtubePut(uploadUrl, headers, body) {
  const { response, data } = await fetchJson(uploadUrl, { method: "PUT", headers, body, redirect: "manual" }, 120_000);
  if (response.status === 200 || response.status === 201) return { done: true, video: data };
  if (response.status === 308) {
    const match = /bytes=0-(\d+)/.exec(response.headers.get("range") || "");
    return { done: false, next: match ? Number(match[1]) + 1 : 0 };
  }
  const error = new Error(`HTTP ${response.status}`);
  error.status = response.status;
  error.data = data;
  throw error;
}

async function uploadVideoToYouTube(uploadUrl, buffer, mimeType) {
  const total = buffer.length;
  let offset = 0;
  let failures = 0;
  while (true) {
    try {
      const end = Math.min(offset + YOUTUBE_CHUNK_SIZE, total) - 1;
      const result = await youtubePut(
        uploadUrl,
        { "Content-Type": mimeType, "Content-Range": `bytes ${offset}-${end}/${total}` },
        buffer.subarray(offset, end + 1)
      );
      if (result.done) return result.video;
      if (result.next <= offset) throw Object.assign(new Error("No progress"), { status: 500 });
      offset = result.next;
    } catch (error) {
      const status = error?.status;
      if (status && status < 500 && status !== 429) throw youtubeApiError(status, error.data);
      failures++;
      if (failures > 5) {
        throw new HttpError(502, "YouTube upload failed, please retry", "YOUTUBE_UPLOAD_FAILED");
      }
      await delay(failures * 1000);
      try {
        const query = await youtubePut(uploadUrl, { "Content-Range": `bytes */${total}` }, undefined);
        if (query.done) return query.video;
        offset = query.next;
      } catch {
        // retry
      }
    }
  }
}

// ------------------------------------------------------------
// YOUTUBE — LECTURE DES VIDÉOS & COMMENTAIRES
// ------------------------------------------------------------
async function youtubeGet(pathname, params, token) {
  const query = new URLSearchParams(params).toString();
  let result;
  try {
    result = await fetchJson(
      `${YOUTUBE_API_BASE}${pathname}?${query}`,
      { headers: { Authorization: `Bearer ${token}`, Accept: "application/json" } },
      20_000
    );
  } catch (error) {
    throw upstreamError("YouTube", error);
  }
  if (!result.response.ok) throw youtubeApiError(result.response.status, result.data);
  return result.data;
}

async function getYouTubeReader(userId, { comments = false } = {}) {
  const account = await getYouTubeAccount(userId);
  if (!account) {
    throw new HttpError(400, "YouTube account not connected", "YOUTUBE_NOT_CONNECTED");
  }
  const scopes = String(account.scope || "").split(/[\s,]+/).filter(Boolean);
  const needed = comments ? [YOUTUBE_FORCE_SSL_SCOPE] : YOUTUBE_READ_SCOPES;
  if (!scopes.some((s) => needed.includes(s))) {
    throw new HttpError(
      409,
      "YouTube permission missing, please reconnect your YouTube account.",
      "YOUTUBE_SCOPE_MISSING"
    );
  }
  if (!account.channel_id) {
    throw new HttpError(409, "YouTube channel unknown, please reconnect.", "YOUTUBE_CHANNEL_MISSING");
  }
  const token = await getValidYouTubeToken(userId);
  return { token, channelId: account.channel_id };
}

function formatYouTubeReply(comment, channelId) {
  const s = comment?.snippet || {};
  return {
    id: comment?.id,
    text: s.textDisplay || s.textOriginal || "",
    author_name: s.authorDisplayName || "",
    author_avatar: s.authorProfileImageUrl || null,
    published_at: s.publishedAt || null,
    is_own: (s.authorChannelId?.value || null) === channelId,
  };
}

function formatYouTubeThread(item, channelId) {
  const top = item.snippet?.topLevelComment?.snippet || {};
  const replies = item.replies?.comments || [];
  const authorChannelId = top.authorChannelId?.value || null;
  return {
    id: item.id,
    video_id: item.snippet?.videoId || top.videoId || null,
    text: top.textDisplay || top.textOriginal || "",
    author_name: top.authorDisplayName || "",
    author_avatar: top.authorProfileImageUrl || null,
    author_channel_id: authorChannelId,
    published_at: top.publishedAt || null,
    like_count: Number(top.likeCount || 0),
    reply_count: Number(item.snippet?.totalReplyCount || 0),
    answered: replies.some((r) => r.snippet?.authorChannelId?.value === channelId),
    is_own: authorChannelId === channelId,
    is_read: false,
    can_reply: Boolean(item.snippet?.canReply),
    replies: replies.map((r) => formatYouTubeReply(r, channelId)),
  };
}

async function getReadCommentIds(userId, ids) {
  if (ids.length === 0) return new Set();
  const { data, error } = await supabaseAdmin
    .from("youtube_comment_reads")
    .select("comment_id")
    .eq("user_id", userId)
    .in("comment_id", ids);
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      console.warn("[youtube] table youtube_comment_reads manquante");
      return new Set();
    }
    throw dbError("youtube_comment_reads.select", error);
  }
  return new Set((data || []).map((row) => row.comment_id));
}

// ============================================================
// YOUTUBE INSIGHTS — HELPERS & CACHE
// ============================================================
const youtubeInsightsCache = new Map();
const INSIGHTS_CACHE_TTL_MS = 5 * 60 * 1000;

function getCachedInsights(key) {
  const entry = youtubeInsightsCache.get(key);
  if (!entry) return null;
  if (Date.now() > entry.expires) {
    youtubeInsightsCache.delete(key);
    return null;
  }
  return entry.data;
}

function setCachedInsights(key, data) {
  if (youtubeInsightsCache.size >= 100) {
    youtubeInsightsCache.delete(youtubeInsightsCache.keys().next().value);
  }
  youtubeInsightsCache.set(key, {
    data,
    expires: Date.now() + INSIGHTS_CACHE_TTL_MS,
  });
}

setInterval(() => {
  const now = Date.now();
  for (const [key, entry] of youtubeInsightsCache) {
    if (entry.expires <= now) youtubeInsightsCache.delete(key);
  }
}, 60_000).unref?.();

function parseDurationToSeconds(duration) {
  if (!duration) return 0;
  const match = duration.match(/PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?/);
  if (!match) return 0;
  const hours = Number(match[1] || 0);
  const minutes = Number(match[2] || 0);
  const seconds = Number(match[3] || 0);
  return hours * 3600 + minutes * 60 + seconds;
}

function isShortVideo(durationIso) {
  return parseDurationToSeconds(durationIso) <= 60;
}

async function fetchVideosInPeriod(ytToken, uploadsPlaylistId, startDate, endDate) {
  const videosMap = new Map();
  let pageToken = null;
  const startMs = new Date(startDate).getTime();
  const endMs = new Date(endDate).getTime() + 24 * 60 * 60 * 1000;

  while (true) {
    const params = new URLSearchParams({
      part: "contentDetails",
      playlistId: uploadsPlaylistId,
      maxResults: "50",
    });
    if (pageToken) params.set("pageToken", pageToken);

    const data = await googleRequest(`${YOUTUBE_API_BASE}/playlistItems?${params.toString()}`, { token: ytToken });

    const items = data.items || [];
    let shouldStop = false;

    for (const item of items) {
      const pubAtStr = item.contentDetails?.videoPublishedAt;
      if (!pubAtStr) continue;

      const pubMs = new Date(pubAtStr).getTime();

      if (pubMs < startMs) {
        shouldStop = true;
        break;
      }

      if (pubMs >= startMs && pubMs <= endMs) {
        videosMap.set(item.contentDetails.videoId, {
          id: item.contentDetails.videoId,
          published_at: pubAtStr,
        });
      }
    }

    if (shouldStop || !data.nextPageToken) break;
    pageToken = data.nextPageToken;
  }

  if (videosMap.size === 0) return [];

  const videoIds = Array.from(videosMap.keys());

  const detailsMap = new Map();
  for (let i = 0; i < videoIds.length; i += 50) {
    const batchIds = videoIds.slice(i, i + 50);
    const params = new URLSearchParams({
      part: "snippet,contentDetails,status",
      id: batchIds.join(","),
    });
    const data = await googleRequest(`${YOUTUBE_API_BASE}/videos?${params.toString()}`, { token: ytToken });

    for (const v of (data.items || [])) {
      const publishAt = v.status?.publishAt || null;
      const isScheduled = Boolean(
        publishAt && new Date(publishAt).getTime() > Date.now()
      );
      detailsMap.set(v.id, {
        title: v.snippet?.title || "Sans titre",
        thumbnail: v.snippet?.thumbnails?.medium?.url || v.snippet?.thumbnails?.default?.url || null,
        duration: v.contentDetails?.duration || "PT0S",
        status: isScheduled ? "scheduled" : "published",
        publish_at: publishAt,
      });
    }
  }

  const statsMap = new Map();

  const chunks = [];
  for (let i = 0; i < videoIds.length; i += 500) {
    chunks.push(videoIds.slice(i, i + 500));
  }

  for (const chunkIds of chunks) {
    const params = new URLSearchParams({
      ids: "channel==MINE",
      startDate: startDate,
      endDate: endDate,
      dimensions: "video",
      metrics: "views,likes,comments,shares",
      filters: `video==${chunkIds.join(",")}`,
    });

    try {
      const report = await googleRequest(`${YOUTUBE_ANALYTICS_API}?${params.toString()}`, { token: ytToken });
      const rows = report.rows || [];
      const headers = report.columnHeaders || [];

      const idxVideo = headers.findIndex(h => h.name === "video");
      const idxViews = headers.findIndex(h => h.name === "views");
      const idxLikes = headers.findIndex(h => h.name === "likes");
      const idxComments = headers.findIndex(h => h.name === "comments");
      const idxShares = headers.findIndex(h => h.name === "shares");

      for (const row of rows) {
        const vidId = row[idxVideo];
        if (vidId) {
          statsMap.set(vidId, {
            views: Number(row[idxViews] || 0),
            likes: Number(row[idxLikes] || 0),
            comments: Number(row[idxComments] || 0),
            shares: Number(row[idxShares] || 0),
          });
        }
      }
    } catch (err) {
      console.warn("[youtube] analytics video stats failed for chunk:", err.message);
    }
  }

  return videoIds.map(id => {
    const info = videosMap.get(id);
    const details = detailsMap.get(id) || {};
    const stats = statsMap.get(id) || { views: 0, likes: 0, comments: 0, shares: 0 };

    return {
      id,
      title: details.title,
      thumbnail: details.thumbnail,
      published_at: info.published_at,
      is_short: isShortVideo(details.duration),
      status: details.status || "published",
      publish_at: details.publish_at || null,
      ...stats,
    };
  });
}

// ============================================================
// GOOGLE DRIVE
// ============================================================
function buildGDriveTokenRow(t) {
  const accessTtl = Number(t.expires_in) || 3600;
  const row = {
    access_token: encryptSecret(t.access_token),
    access_expires_at: iso(Date.now() + accessTtl * 1000),
    updated_at: new Date().toISOString(),
  };
  if (t.refresh_token) row.refresh_token = encryptSecret(t.refresh_token);
  if (t.scope) row.scope = t.scope;
  return row;
}

async function saveGDriveTokens(userId, t, extra = {}) {
  const { error } = await supabaseAdmin
    .from("google_drive_accounts")
    .upsert({ user_id: userId, workspace_id: await workspaceIdForUser(userId), ...buildGDriveTokenRow(t), ...extra }, { onConflict: "workspace_id" });
  if (error) throw dbError("google_drive_accounts upsert", error);
}

const getGDriveAccount = (userId) => selectTokenRow("google_drive_accounts", userId);

async function getValidGDriveToken(userId) {
  const load = async () => {
    const account = await getGDriveAccount(userId);
    if (!account) throw new HttpError(400, "Google Drive account not connected", "GDRIVE_NOT_CONNECTED");
    return account;
  };
  const first = await load();
  if (isTokenFresh(first)) return first.access_token;
  return withLock(`gdrive-refresh:${userId}`, async () => {
    for (let attempt = 0; attempt < 2; attempt++) {
      const account = await load();
      if (isTokenFresh(account)) return account.access_token;
      if (!account.refresh_token) throw reconnectError("Google Drive", "GDRIVE_REFRESH_EXPIRED");
      let refreshed;
      try {
        refreshed = await googleRequest(GOOGLE_TOKEN_URL, {
          method: "POST",
          form: {
            client_id: GDRIVE_CLIENT_ID,
            client_secret: GDRIVE_CLIENT_SECRET,
            grant_type: "refresh_token",
            refresh_token: account.refresh_token,
          },
        });
      } catch (error) {
        if (error instanceof HttpError && error.code === "invalid_grant") {
          throw reconnectError("Google Drive", "GDRIVE_REFRESH_EXPIRED");
        }
        throw error;
      }
      if (!refreshed?.access_token) {
        throw new HttpError(502, "Google returned an invalid token response", "GDRIVE_BAD_TOKEN_RESPONSE");
      }
      const applied = await updateTokensIfUnchanged(
        "google_drive_accounts",
        userId,
        account,
        buildGDriveTokenRow(refreshed)
      );
      if (applied) return refreshed.access_token;
    }
    throw new HttpError(409, "Google Drive account changed during token refresh, please retry", "GDRIVE_REFRESH_CONFLICT");
  });
}

async function gdriveRequest(requestUrl, { method = "GET", token, headers = {}, body, timeoutMs = 20_000 } = {}) {
  let result;
  try {
    result = await fetchJson(
      requestUrl,
      { method, headers: { Authorization: `Bearer ${token}`, Accept: "application/json", ...headers }, body },
      timeoutMs
    );
  } catch (error) {
    throw upstreamError("Google Drive", error);
  }
  const { response, data } = result;
  if (!response.ok) {
    const reason = data?.error?.errors?.[0]?.reason || data?.error?.status;
    if (response.status === 401) throw reconnectError("Google Drive", "GDRIVE_REFRESH_EXPIRED");
    if (reason === "insufficientPermissions" || reason === "ACCESS_TOKEN_SCOPE_INSUFFICIENT") {
      throw new HttpError(409, "Google Drive permission missing, please reconnect your Google Drive account.", "GDRIVE_SCOPE_MISSING");
    }
    if (reason === "storageQuotaExceeded") throw new HttpError(400, "Your Google Drive is full.", reason);
    if (reason === "rateLimitExceeded" || reason === "userRateLimitExceeded") {
      throw new HttpError(429, "Google Drive rate limit reached. Please try again shortly.", reason);
    }
    throw new HttpError(
      upstreamStatus(response.status),
      data?.error?.message || `Google Drive error (HTTP ${response.status})`,
      reason
    );
  }
  return data;
}

const GDRIVE_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;
function parseGDriveFolderId(value) {
  const id = String(value ?? "").trim();
  if (!id || id === "root") return "root";
  if (!GDRIVE_ID_PATTERN.test(id)) throw new HttpError(400, "Invalid Google Drive folder id", "INVALID_GDRIVE_ID");
  return id;
}

// ============================================================
// GOOGLE PHOTOS
// ============================================================
function buildGPhotosTokenRow(t) {
  const row = {
    access_token: encryptSecret(t.access_token),
    access_expires_at: iso(Date.now() + (Number(t.expires_in) || 3600) * 1000),
    updated_at: new Date().toISOString(),
  };
  if (t.refresh_token) row.refresh_token = encryptSecret(t.refresh_token);
  if (t.scope) row.scope = t.scope;
  return row;
}

async function saveGPhotosTokens(userId, t, extra = {}) {
  const { error } = await supabaseAdmin
    .from("google_photos_accounts")
    .upsert({ user_id: userId, workspace_id: await workspaceIdForUser(userId), ...buildGPhotosTokenRow(t), ...extra }, { onConflict: "workspace_id" });
  if (error) throw dbError("google_photos_accounts upsert", error);
}

const getGPhotosAccount = (userId) => selectTokenRow("google_photos_accounts", userId);

async function getValidGPhotosToken(userId) {
  const load = async () => {
    const account = await getGPhotosAccount(userId);
    if (!account) throw new HttpError(400, "Google Photos account not connected", "GPHOTOS_NOT_CONNECTED");
    return account;
  };
  const first = await load();
  if (isTokenFresh(first)) return first.access_token;
  return withLock(`gphotos-refresh:${userId}`, async () => {
    for (let attempt = 0; attempt < 2; attempt++) {
      const account = await load();
      if (isTokenFresh(account)) return account.access_token;
      if (!account.refresh_token) throw reconnectError("Google Photos", "GPHOTOS_REFRESH_EXPIRED");
      let refreshed;
      try {
        refreshed = await googleRequest(GOOGLE_TOKEN_URL, {
          method: "POST",
          form: {
            client_id: GPHOTOS_CLIENT_ID,
            client_secret: GPHOTOS_CLIENT_SECRET,
            grant_type: "refresh_token",
            refresh_token: account.refresh_token,
          },
        });
      } catch (error) {
        if (error instanceof HttpError && error.code === "invalid_grant") {
          throw reconnectError("Google Photos", "GPHOTOS_REFRESH_EXPIRED");
        }
        throw error;
      }
      if (!refreshed?.access_token) {
        throw new HttpError(502, "Google returned an invalid token response", "GPHOTOS_BAD_TOKEN_RESPONSE");
      }
      const applied = await updateTokensIfUnchanged(
        "google_photos_accounts", userId, account, buildGPhotosTokenRow(refreshed)
      );
      if (applied) return refreshed.access_token;
    }
    throw new HttpError(409, "Google Photos account changed during token refresh, please retry", "GPHOTOS_REFRESH_CONFLICT");
  });
}

async function gphotosPicker(pathname, { method = "GET", token, json } = {}) {
  let result;
  try {
    result = await fetchJson(
      `${GPHOTOS_PICKER_API}${pathname}`,
      {
        method,
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/json",
          ...(json ? { "Content-Type": "application/json" } : {}),
        },
        body: json ? JSON.stringify(json) : undefined,
      },
      20_000
    );
  } catch (error) {
    throw upstreamError("Google Photos", error);
  }
  const { response, data } = result;
  if (!response.ok) {
    if (response.status === 401) throw reconnectError("Google Photos", "GPHOTOS_REFRESH_EXPIRED");
    if (response.status === 403) {
      throw new HttpError(409, "Google Photos permission missing, please reconnect.", "GPHOTOS_SCOPE_MISSING");
    }
    throw new HttpError(
      upstreamStatus(response.status),
      data?.error?.message || `Google Photos error (HTTP ${response.status})`,
      data?.error?.status
    );
  }
  return data;
}

function parseGPhotosSessionId(value) {
  const id = String(value ?? "").trim();
  if (!GPHOTOS_SESSION_ID.test(id)) throw new HttpError(400, "Invalid session id", "INVALID_GPHOTOS_SESSION");
  return id;
}

function isGoogleMediaHost(hostname) {
  const h = hostname.toLowerCase();
  return h === "googleusercontent.com" || h.endsWith(".googleusercontent.com");
}

// ============================================================
// CANVA
// ============================================================
const canvaPkce = new Map();
const CANVA_PKCE_TTL_MS = 10 * 60 * 1000;

function createCanvaPkce(state) {
  const now = Date.now();
  for (const [key, entry] of canvaPkce) {
    if (entry.expires <= now) canvaPkce.delete(key);
  }
  if (canvaPkce.size > 5_000) canvaPkce.delete(canvaPkce.keys().next().value);
  const verifier = crypto.randomBytes(48).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  canvaPkce.set(sha256(state), { verifier, expires: now + CANVA_PKCE_TTL_MS });
  return challenge;
}

function takeCanvaVerifier(state) {
  const key = sha256(state);
  const entry = canvaPkce.get(key);
  canvaPkce.delete(key);
  return entry && entry.expires > Date.now() ? entry.verifier : null;
}

async function canvaApi(pathname, { method = "GET", token, basic = false, form, json } = {}) {
  const headers = { Accept: "application/json" };
  let body;
  if (basic) {
    headers.Authorization = "Basic " + Buffer.from(`${CANVA_CLIENT_ID}:${CANVA_CLIENT_SECRET}`).toString("base64");
  } else if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  if (form) {
    headers["Content-Type"] = "application/x-www-form-urlencoded";
    body = new URLSearchParams(form).toString();
  } else if (json) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(json);
  }
  let result;
  try {
    result = await fetchJson(`${CANVA_API_BASE}${pathname}`, { method, headers, body }, 20_000);
  } catch (error) {
    throw upstreamError("Canva", error);
  }
  const { response, data } = result;
  if (!response.ok) {
    const error = new HttpError(
      upstreamStatus(response.status),
      data.message ||
        data.error_description ||
        (typeof data.error === "string" ? data.error : "") ||
        `Canva error (HTTP ${response.status})`,
      data.code || (typeof data.error === "string" ? data.error : undefined)
    );
    error.upstreamStatus = response.status;
    throw error;
  }
  return data;
}

function buildCanvaTokenRow(t) {
  const accessTtl = Number(t.expires_in) || 4 * 60 * 60;
  const row = {
    access_token: encryptSecret(t.access_token),
    access_expires_at: iso(Date.now() + accessTtl * 1000),
    updated_at: new Date().toISOString(),
  };
  if (t.refresh_token) row.refresh_token = encryptSecret(t.refresh_token);
  if (t.scope) row.scope = t.scope;
  return row;
}

async function saveCanvaTokens(userId, t, extra = {}) {
  const { error } = await supabaseAdmin
    .from("canva_accounts")
    .upsert({ user_id: userId, workspace_id: await workspaceIdForUser(userId), ...buildCanvaTokenRow(t), ...extra }, { onConflict: "workspace_id" });
  if (error) throw dbError("canva_accounts upsert", error);
}

const getCanvaAccount = (userId) => selectTokenRow("canva_accounts", userId);

async function getValidCanvaToken(userId) {
  const load = async () => {
    const account = await getCanvaAccount(userId);
    if (!account) throw new HttpError(400, "Canva account not connected", "CANVA_NOT_CONNECTED");
    return account;
  };
  const first = await load();
  if (isTokenFresh(first)) return first.access_token;
  return withLock(`canva-refresh:${userId}`, async () => {
    for (let attempt = 0; attempt < 2; attempt++) {
      const account = await load();
      if (isTokenFresh(account)) return account.access_token;
      if (!account.refresh_token) throw reconnectError("Canva", "CANVA_REFRESH_EXPIRED");
      let refreshed;
      try {
        refreshed = await canvaApi("/oauth/token", {
          method: "POST",
          basic: true,
          form: { grant_type: "refresh_token", refresh_token: account.refresh_token },
        });
      } catch (error) {
        if (
          error instanceof HttpError &&
          (error.upstreamStatus === 400 ||
            error.upstreamStatus === 401 ||
            error.code === "invalid_grant")
        ) {
          throw reconnectError("Canva", "CANVA_REFRESH_EXPIRED");
        }
        throw error;
      }
      if (!refreshed?.access_token) {
        throw new HttpError(502, "Canva returned an invalid token response", "CANVA_BAD_TOKEN_RESPONSE");
      }
      const applied = await updateTokensIfUnchanged(
        "canva_accounts",
        userId,
        account,
        buildCanvaTokenRow(refreshed)
      );
      if (applied) return refreshed.access_token;
    }
    throw new HttpError(409, "Canva account changed during token refresh, please retry", "CANVA_REFRESH_CONFLICT");
  });
}

// ============================================================
// DROPBOX
// ============================================================
const DROPBOX_FRIENDLY_ERRORS = {
  insufficient_space: "Your Dropbox is full.",
  "path/not_found": "File or folder not found in Dropbox.",
  "path/conflict": "A file already exists at this path.",
  "path/malformed_path": "Invalid Dropbox path.",
  missing_scope: "Dropbox permission missing, please reconnect your Dropbox account.",
};

const dropboxArgHeader = (obj) =>
  JSON.stringify(obj).replace(/[\u007f-\uffff]/g, (c) =>
    "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")
  );

function dropboxApiError(response, data) {
  const summary = String(data?.error_summary || "");
  const tag = data?.error?.[".tag"];
  if (response.status === 401) {
    return reconnectError("Dropbox", "DROPBOX_REFRESH_EXPIRED");
  }
  if (tag === "missing_scope") {
    return new HttpError(409, DROPBOX_FRIENDLY_ERRORS.missing_scope, "DROPBOX_SCOPE_MISSING");
  }
  const key = Object.keys(DROPBOX_FRIENDLY_ERRORS).find((k) => summary.startsWith(k) || summary.includes(k));
  const error = new HttpError(
    response.status === 429 ? 429 : response.status >= 500 ? 502 : 400,
    (key && DROPBOX_FRIENDLY_ERRORS[key]) || summary || `Dropbox error (HTTP ${response.status})`,
    key || "DROPBOX_ERROR"
  );
  error.upstreamStatus = response.status;
  return error;
}

async function dropboxRpc(pathname, { token, json } = {}) {
  const headers = { Authorization: `Bearer ${token}` };
  let body;
  if (json) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(json);
  }
  let result;
  try {
    result = await fetchJson(`${DROPBOX_API}${pathname}`, { method: "POST", headers, body }, 20_000);
  } catch (error) {
    throw upstreamError("Dropbox", error);
  }
  if (!result.response.ok) throw dropboxApiError(result.response, result.data);
  return result.data;
}

async function dropboxToken(form) {
  let result;
  try {
    result = await fetchJson(
      DROPBOX_TOKEN_URL,
      {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          client_id: DROPBOX_APP_KEY,
          client_secret: DROPBOX_APP_SECRET,
          ...form,
        }).toString(),
      },
      20_000
    );
  } catch (error) {
    throw upstreamError("Dropbox", error);
  }
  const { response, data } = result;
  if (!response.ok) {
    const error = new HttpError(
      upstreamStatus(response.status),
      data.error_description || (typeof data.error === "string" ? data.error : "") || `Dropbox error (HTTP ${response.status})`,
      typeof data.error === "string" ? data.error : undefined
    );
    error.upstreamStatus = response.status;
    throw error;
  }
  return data;
}

function buildDropboxTokenRow(t) {
  const accessTtl = Number(t.expires_in) || 4 * 60 * 60;
  const row = {
    access_token: encryptSecret(t.access_token),
    access_expires_at: iso(Date.now() + accessTtl * 1000),
    updated_at: new Date().toISOString(),
  };
  if (t.refresh_token) row.refresh_token = encryptSecret(t.refresh_token);
  if (t.scope) row.scope = t.scope;
  if (t.account_id) row.account_id = t.account_id;
  return row;
}

async function saveDropboxTokens(userId, t, extra = {}) {
  const { error } = await supabaseAdmin
    .from("dropbox_accounts")
    .upsert({ user_id: userId, workspace_id: await workspaceIdForUser(userId), ...buildDropboxTokenRow(t), ...extra }, { onConflict: "workspace_id" });
  if (error) throw dbError("dropbox_accounts upsert", error);
}

const getDropboxAccount = (userId) => selectTokenRow("dropbox_accounts", userId);

async function getValidDropboxToken(userId) {
  const load = async () => {
    const account = await getDropboxAccount(userId);
    if (!account) throw new HttpError(400, "Dropbox account not connected", "DROPBOX_NOT_CONNECTED");
    return account;
  };
  const first = await load();
  if (isTokenFresh(first)) return first.access_token;
  return withLock(`dropbox-refresh:${userId}`, async () => {
    for (let attempt = 0; attempt < 2; attempt++) {
      const account = await load();
      if (isTokenFresh(account)) return account.access_token;
      if (!account.refresh_token) throw reconnectError("Dropbox", "DROPBOX_REFRESH_EXPIRED");
      let refreshed;
      try {
        refreshed = await dropboxToken({
          grant_type: "refresh_token",
          refresh_token: account.refresh_token,
        });
      } catch (error) {
        if (
          error instanceof HttpError &&
          (error.code === "invalid_grant" || error.upstreamStatus === 400 || error.upstreamStatus === 401)
        ) {
          throw reconnectError("Dropbox", "DROPBOX_REFRESH_EXPIRED");
        }
        throw error;
      }
      if (!refreshed?.access_token) {
        throw new HttpError(502, "Dropbox returned an invalid token response", "DROPBOX_BAD_TOKEN_RESPONSE");
      }
      const applied = await updateTokensIfUnchanged(
        "dropbox_accounts",
        userId,
        account,
        buildDropboxTokenRow(refreshed)
      );
      if (applied) return refreshed.access_token;
    }
    throw new HttpError(409, "Dropbox account changed during token refresh, please retry", "DROPBOX_REFRESH_CONFLICT");
  });
}

function parseDropboxPath(value, { allowRoot = false } = {}) {
  const path = String(value ?? "").trim();
  if (allowRoot && (path === "" || path === "/")) return "";
  if (!path.startsWith("/") || path.length > 1000 || path.includes("..") || /[\u0000-\u001f]/.test(path)) {
    throw new HttpError(400, "Invalid Dropbox path", "INVALID_DROPBOX_PATH");
  }
  return path;
}

// ============================================================
// INSTAGRAM — HELPERS
// ============================================================
async function instagramGraphRequest(pathname, params = {}) {
  const query = new URLSearchParams(params).toString();
  let result;
  try {
    result = await fetchJson(
      `${INSTAGRAM_GRAPH_API}${pathname}${query ? `?${query}` : ""}`,
      {},
      20_000
    );
  } catch (error) {
    throw upstreamError("Instagram Graph", error);
  }
  const { response, data } = result;
  if (!response.ok) {
    const msg =
      data?.error?.message || `Instagram Graph error (HTTP ${response.status})`;
    throw new HttpError(
      upstreamStatus(response.status),
      msg,
      data?.error?.code ? String(data.error.code) : undefined
    );
  }
  return data;
}

async function saveInstagramTokens(userId, t, extra = {}) {
  const row = {
    user_id: userId,
    workspace_id: await workspaceIdForUser(userId),
    access_token: encryptSecret(t.access_token),
    access_expires_at: t.expires_in
      ? iso(Date.now() + Number(t.expires_in) * 1000)
      : null,
    updated_at: new Date().toISOString(),
    ...extra,
  };
  const { error } = await supabaseAdmin
    .from("instagram_accounts")
    .upsert(row, { onConflict: "workspace_id" });
  if (error) throw dbError("instagram_accounts upsert", error);
}

const getInstagramAccount = (userId) =>
  selectTokenRow("instagram_accounts", userId);

async function getValidInstagramToken(userId) {
  const account = await getInstagramAccount(userId);
  if (!account) {
    throw new HttpError(
      400,
      "Instagram account not connected",
      "INSTAGRAM_NOT_CONNECTED"
    );
  }
  if (!account.access_token) {
    throw reconnectError("Instagram", "INSTAGRAM_REFRESH_EXPIRED");
  }
  // SUAT : pas d'expiration → pas de refresh.
  return account;
}

// ============================================================
// ROUTEUR
// ============================================================
const routes = new Map();
function route(methods, pathname, handler, { auth = false } = {}) {
  for (const method of [].concat(methods)) {
    routes.set(`${method} ${pathname}`, { handler, auth });
  }
}

// ============================================================
// ROUTES — WORKSPACES
// ============================================================
async function workspaceMembership(workspaceId, userId) {
  const { data, error } = await supabaseAdmin
    .from("workspace_members")
    .select("workspace_id,user_id,role")
    .eq("workspace_id", workspaceId)
    .eq("user_id", userId)
    .maybeSingle();
  if (error) throw dbError("workspace_members.lookup", error);
  return data || null;
}

async function personalWorkspaceId(userId) {
  const { data, error } = await supabaseAdmin
    .from("workspaces")
    .select("id")
    .eq("owner_id", userId)
    .eq("kind", "personal")
    .maybeSingle();
  if (error) throw dbError("workspaces.personal", error);
  if (data?.id) return data.id;
  // Self-heal: the signup trigger may have been skipped (e.g. older accounts or a failed trigger).
  const { data: userData } = await supabaseAdmin.auth.admin.getUserById(userId);
  const u = userData?.user;
  const meta = u?.user_metadata || {};
  const name = (
    [meta.first_name, meta.last_name].filter(Boolean).join(" ").trim() ||
    String(u?.email || "").split("@")[0] ||
    "Personal workspace"
  ).slice(0, 80);
  const { error: insertError } = await supabaseAdmin
    .from("workspaces")
    .insert({ name, kind: "personal", owner_id: userId });
  if (insertError && insertError.code !== "23505") throw dbError("workspaces.personal.insert", insertError);
  const { data: created, error: createError } = await supabaseAdmin
    .from("workspaces")
    .select("id")
    .eq("owner_id", userId)
    .eq("kind", "personal")
    .maybeSingle();
  if (createError) throw dbError("workspaces.personal.create", createError);
  if (!created?.id) throw new HttpError(409, "Your personal workspace has not been initialized.", "PERSONAL_WORKSPACE_MISSING");
  await supabaseAdmin
    .from("workspace_members")
    .upsert({ workspace_id: created.id, user_id: userId, role: "Owner" }, { onConflict: "workspace_id,user_id", ignoreDuplicates: true });
  return created.id;
}

async function resolveWorkspaceIdForUser(userId, requestedId) {
  if (typeof requestedId === "string" && requestedId.trim()) {
    const membership = await workspaceMembership(requestedId.trim(), userId);
    if (!membership) throw new HttpError(403, "You are not a member of this workspace.", "WORKSPACE_FORBIDDEN");
    return membership.workspace_id;
  }
  return personalWorkspaceId(userId);
}

async function requireWorkspaceRole(workspaceId, userId, allowedRoles) {
  const membership = await workspaceMembership(workspaceId, userId);
  if (!membership) throw new HttpError(403, "You are not a member of this workspace.", "WORKSPACE_FORBIDDEN");
  if (!allowedRoles.includes(membership.role)) {
    throw new HttpError(403, "Your workspace role does not allow this action.", "WORKSPACE_ROLE_FORBIDDEN");
  }
  return membership;
}

async function writeWorkspaceActivity(workspaceId, actorId, action, entityType, entityId = null, metadata = {}) {
  try {
    const { error } = await supabaseAdmin.from("workspace_activity").insert({
      workspace_id: workspaceId,
      actor_id: actorId || null,
      action,
      entity_type: entityType,
      entity_id: entityId || null,
      metadata: metadata && typeof metadata === "object" ? metadata : {},
    });
    if (error) console.warn("[workspace.activity] Could not write activity:", error.message);
  } catch (error) {
    console.warn("[workspace.activity] Could not write activity:", error?.message || error);
  }
}

async function writeWorkspaceNotifications({
  workspaceId,
  actorId,
  type,
  entityType,
  entityId = null,
  message,
  recipientIds = [],
}) {
  const recipients = [...new Set((recipientIds || []).filter((id) => id && id !== actorId))];
  if (!recipients.length) return;
  const rows = recipients.map((recipientId) => ({
    workspace_id: workspaceId,
    recipient_id: recipientId,
    actor_id: actorId || null,
    notification_type: type,
    entity_type: entityType,
    entity_id: entityId || null,
    message: String(message || "Workspace update").slice(0, 240),
  }));
  try {
    const { error } = await supabaseAdmin.from("workspace_notifications").insert(rows);
    if (error) console.warn("[workspace.notifications] Could not write notifications:", error.message);
  } catch (error) {
    console.warn("[workspace.notifications] Could not write notifications:", error?.message || error);
  }
}

async function getWorkspaceProfileMap(userIds) {
  const ids = [...new Set((userIds || []).filter(Boolean))];
  const entries = await Promise.all(ids.map(async (id) => {
    try {
      const { data, error } = await supabaseAdmin.auth.admin.getUserById(id);
      if (error || !data?.user) return [id, { name: "Stone member", avatar_url: null }];
      const profile = data.user;
      const metadata = profile.user_metadata || {};
      const fullName = [metadata.first_name, metadata.last_name].filter(Boolean).join(" ").trim()
        || String(metadata.full_name || metadata.name || "").trim();
      return [id, {
        name: fullName || profile.email?.split("@")[0] || "Stone member",
        avatar_url: metadata.custom_avatar_url || metadata.avatar_url || metadata.picture || null,
      }];
    } catch {
      return [id, { name: "Stone member", avatar_url: null }];
    }
  }));
  return new Map(entries);
}


route("GET", "/api/workspaces", async ({ res, user }) => {
  const { data: memberships, error } = await supabaseAdmin
    .from("workspace_members")
    .select("workspace_id,role,joined_at")
    .eq("user_id", user.id)
    .order("joined_at", { ascending: true });
  if (error) throw dbError("workspace_members.list", error);
  const ids = (memberships || []).map((item) => item.workspace_id);
  if (!ids.length) {
    sendJson(res, 200, { success: true, workspaces: [] }, { "Cache-Control": "no-store" });
    return;
  }
  const { data: workspaces, error: workspaceError } = await supabaseAdmin
    .from("workspaces")
    .select("id,name,kind,owner_id,avatar_url,require_post_approval,created_at,updated_at")
    .in("id", ids)
    .order("created_at", { ascending: true });
  if (workspaceError) throw dbError("workspaces.list", workspaceError);

  const membersByWorkspace = {};
  // Pending invitations may target an existing Stone account. Resolve those
  // accounts once per request so the invitation list can show their real name
  // and profile photo without exposing user data outside the invited workspace.
  let pendingAuthProfilesPromise = null;
  const getPendingAuthProfiles = async () => {
    if (!pendingAuthProfilesPromise) {
      pendingAuthProfilesPromise = (async () => {
        const profiles = new Map();
        const perPage = 1000;
        let page = 1;
        try {
          while (true) {
            const { data, error } = await supabaseAdmin.auth.admin.listUsers({ page, perPage });
            if (error) throw error;
            const users = Array.isArray(data?.users) ? data.users : [];
            users.forEach((profile) => {
              const email = normalizeEmail(profile?.email);
              if (email) profiles.set(email, profile);
            });
            if (users.length < perPage) break;
            page += 1;
          }
        } catch (error) {
          console.warn("[Stone] Could not resolve profiles for pending workspace invitations:", error?.message || error);
        }
        return profiles;
      })();
    }
    return pendingAuthProfilesPromise;
  };

  await Promise.all((workspaces || []).map(async (workspace) => {
    const { data: rows, error: memberError } = await supabaseAdmin
      .from("workspace_members")
      .select("user_id,role,joined_at")
      .eq("workspace_id", workspace.id)
      .order("joined_at", { ascending: true });
    if (memberError) throw dbError("workspace_members.list members", memberError);
    const acceptedMembers = await Promise.all((rows || []).map(async (member) => {
      const result = await supabaseAdmin.auth.admin.getUserById(member.user_id);
      const profile = result?.data?.user;
      const metadata = profile?.user_metadata || {};
      const name = [metadata.first_name, metadata.last_name].filter(Boolean).join(" ").trim()
        || profile?.email?.split("@")[0]
        || "Stone member";
      return {
        id: member.user_id,
        name,
        email: profile?.email || null,
        avatar_url: metadata.custom_avatar_url || metadata.avatar_url || null,
        role: member.role,
        joined_at: member.joined_at,
      };
    }));
    const { data: pendingInvites, error: inviteError } = await supabaseAdmin
      .from("workspace_invitations")
      .select("id,allowed_emails,invitee_emails,role,email,created_at")
      .eq("workspace_id", workspace.id)
      .gt("expires_at", new Date().toISOString());
    if (inviteError) throw dbError("workspace_invitations.list", inviteError);
    const acceptedEmails = new Set(
      acceptedMembers.map((member) => normalizeEmail(member.email)).filter(Boolean)
    );
    const pendingEmailEntries = (pendingInvites || []).flatMap((invite) => {
      const emails = Array.isArray(invite.invitee_emails) && invite.invitee_emails.length
        ? invite.invitee_emails
        : Array.isArray(invite.allowed_emails) && invite.allowed_emails.length
          ? invite.allowed_emails
          : invite.email ? [invite.email] : [];
      return emails
        .filter((email) => !acceptedEmails.has(normalizeEmail(email)))
        .map((email) => ({ invite, email }));
    });
    const pendingProfiles = pendingEmailEntries.length
      ? await getPendingAuthProfiles()
      : new Map();
    const pendingMembers = pendingEmailEntries.map(({ invite, email }) => {
      const profile = pendingProfiles.get(normalizeEmail(email));
      const metadata = profile?.user_metadata || {};
      const profileName = [
        metadata.first_name,
        metadata.last_name,
      ].filter(Boolean).join(" ").trim()
        || String(metadata.full_name || metadata.name || "").trim();
      return {
        id: "pending-" + invite.id + "-" + (profile?.id || email),
        invitation_id: invite.id,
        name: profileName || email.split("@")[0].replace(/[._-]+/g, " "),
        email: profile?.email || email,
        avatar_url: metadata.custom_avatar_url || metadata.avatar_url || metadata.picture || null,
        role: invite.role,
        invited_at: invite.created_at || null,
        pending: true,
      };
    });
    membersByWorkspace[workspace.id] = [...acceptedMembers, ...pendingMembers];
  }));

  const roleById = new Map((memberships || []).map((item) => [item.workspace_id, item.role]));
  sendJson(res, 200, {
    success: true,
    workspaces: (workspaces || []).map((workspace) => ({
      ...workspace,
      role: roleById.get(workspace.id) || "Viewer",
      members: membersByWorkspace[workspace.id] || [],
    })),
  }, { "Cache-Control": "no-store, private" });
}, { auth: true });

route("POST", "/api/workspaces/presence", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "").trim();
  if (!workspaceId) throw new HttpError(400, "A workspace id is required.");

  const { data: workspace, error: workspaceError } = await supabaseAdmin
    .from("workspaces")
    .select("id,kind")
    .eq("id", workspaceId)
    .maybeSingle();
  if (workspaceError) throw dbError("workspaces.presence lookup", workspaceError);
  if (!workspace || workspace.kind !== "shared") {
    throw new HttpError(404, "Shared workspace not found.");
  }

  await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin", "Editor", "Viewer"]);

  const lastSeenAt = new Date().toISOString();
  const { error: upsertError } = await supabaseAdmin
    .from("workspace_presence")
    .upsert(
      { workspace_id: workspaceId, user_id: user.id, last_seen_at: lastSeenAt },
      { onConflict: "workspace_id,user_id" }
    );
  if (upsertError) throw dbError("workspace_presence.update", upsertError);

  // Consider a member online while their workspace session has checked in
  // during the last 75 seconds. The client refreshes this heartbeat every 20s.
  const onlineSince = new Date(Date.now() - 75_000).toISOString();
  const { data: onlineRows, error: onlineError } = await supabaseAdmin
    .from("workspace_presence")
    .select("user_id")
    .eq("workspace_id", workspaceId)
    .gte("last_seen_at", onlineSince);
  if (onlineError) throw dbError("workspace_presence.list", onlineError);

  sendJson(res, 200, {
    success: true,
    online_user_ids: [...new Set((onlineRows || []).map((row) => row.user_id))],
    server_time: lastSeenAt,
  }, { "Cache-Control": "no-store, private" });
}, { auth: true });

route("POST", "/api/workspaces/leave", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "").trim();
  if (!workspaceId) throw new HttpError(400, "A workspace id is required.");

  const membership = await workspaceMembership(workspaceId, user.id);
  if (!membership) {
    throw new HttpError(403, "You are not a member of this workspace.", "WORKSPACE_FORBIDDEN");
  }

  const { data: workspace, error: workspaceError } = await supabaseAdmin
    .from("workspaces")
    .select("id,kind,owner_id")
    .eq("id", workspaceId)
    .maybeSingle();
  if (workspaceError) throw dbError("workspaces.leave lookup", workspaceError);
  if (!workspace || workspace.kind !== "shared") {
    throw new HttpError(404, "Shared workspace not found.", "WORKSPACE_NOT_FOUND");
  }
  if (membership.role === "Owner" || workspace.owner_id === user.id) {
    throw new HttpError(
      403,
      "The workspace owner cannot leave before transferring ownership.",
      "WORKSPACE_OWNER_CANNOT_LEAVE"
    );
  }

  const { error: presenceError } = await supabaseAdmin
    .from("workspace_presence")
    .delete()
    .eq("workspace_id", workspaceId)
    .eq("user_id", user.id);
  if (presenceError) {
    console.warn("[workspaces.leave] Could not clear member presence:", presenceError.message);
  }

  const { data: removedMembership, error: removeError } = await supabaseAdmin
    .from("workspace_members")
    .delete()
    .eq("workspace_id", workspaceId)
    .eq("user_id", user.id)
    .select("workspace_id")
    .maybeSingle();
  if (removeError) throw dbError("workspace_members.leave", removeError);
  if (!removedMembership) {
    throw new HttpError(409, "Workspace membership was already removed.", "WORKSPACE_MEMBERSHIP_MISSING");
  }

  sendJson(res, 200, { success: true, workspace_id: workspaceId });
}, { auth: true });

route("DELETE", "/api/workspaces", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "").trim();
  if (!workspaceId) throw new HttpError(400, "A workspace id is required.");

  const { data: workspace, error: workspaceError } = await supabaseAdmin
    .from("workspaces")
    .select("id,kind,owner_id,avatar_url")
    .eq("id", workspaceId)
    .maybeSingle();
  if (workspaceError) throw dbError("workspaces.delete lookup", workspaceError);
  if (!workspace || workspace.kind !== "shared") {
    throw new HttpError(404, "Shared workspace not found.", "WORKSPACE_NOT_FOUND");
  }
  if (workspace.owner_id !== user.id) {
    throw new HttpError(403, "Only the workspace owner can delete this workspace.", "WORKSPACE_OWNER_REQUIRED");
  }

  // Remove the workspace row only after verifying its owner and kind. All
  // workspace-scoped records use ON DELETE CASCADE foreign keys.
  const { data: deleted, error: deleteError } = await supabaseAdmin
    .from("workspaces")
    .delete()
    .eq("id", workspaceId)
    .eq("owner_id", user.id)
    .eq("kind", "shared")
    .select("id")
    .maybeSingle();
  if (deleteError) throw dbError("workspaces.delete", deleteError);
  if (!deleted) throw new HttpError(409, "Workspace could not be deleted.", "WORKSPACE_DELETE_CONFLICT");

  const avatarPath = workspace.avatar_url
    ? extractAvatarStoragePath(workspace.avatar_url)
    : null;
  if (avatarPath?.startsWith(`workspaces/${workspaceId}/`)) {
    const { error: storageError } = await supabaseAdmin.storage.from(AVATAR_BUCKET).remove([avatarPath]);
    if (storageError) console.warn("[workspaces.delete] Could not remove workspace avatar:", storageError.message);
  }

  sendJson(res, 200, { success: true, workspace_id: workspaceId });
}, { auth: true });

route("POST", "/api/workspaces/shared", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const requestedName = String(body.name || "").trim();
  const name = (requestedName || (user.user_metadata?.first_name
    ? user.user_metadata.first_name + "'s workspace"
    : "Shared workspace")).slice(0, 80);

  const { data: workspace, error } = await supabaseAdmin
    .from("workspaces")
    .insert({ name, kind: "shared", owner_id: user.id, require_post_approval: true })
    .select("id,name,kind,owner_id,avatar_url,require_post_approval")
    .single();
  if (error) throw dbError("workspaces.shared create", error);

  const { error: memberError } = await supabaseAdmin
    .from("workspace_members")
    .insert({ workspace_id: workspace.id, user_id: user.id, role: "Owner" });
  if (memberError) {
    await supabaseAdmin.from("workspaces").delete().eq("id", workspace.id).eq("owner_id", user.id);
    throw dbError("workspace_members.owner create", memberError);
  }

  sendJson(res, 201, { success: true, workspace: { ...workspace, role: "Owner", members: [] }, created: true });
}, { auth: true });

route("PATCH", "/api/workspaces/rename", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "");
  const name = String(body.name || "").trim();
  if (!workspaceId || name.length < 1 || name.length > 80) {
    throw new HttpError(400, "A workspace and a name between 1 and 80 characters are required.");
  }
  await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin"]);
  const { data, error } = await supabaseAdmin
    .from("workspaces")
    .update({ name, updated_at: new Date().toISOString() })
    .eq("id", workspaceId)
    .select("id,name,kind,owner_id,avatar_url")
    .single();
  if (error) throw dbError("workspaces.rename", error);
  sendJson(res, 200, { success: true, workspace: data });
}, { auth: true });

route("GET", "/api/workspaces/activity", async ({ res, url, user }) => {
  const workspaceId = String(url.searchParams.get("workspace_id") || "").trim();
  if (!workspaceId) throw new HttpError(400, "A workspace id is required.");
  await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin", "Editor", "Viewer"]);
  const requestedLimit = Number(url.searchParams.get("limit") || 30);
  const limit = Number.isFinite(requestedLimit) ? Math.min(100, Math.max(1, Math.trunc(requestedLimit))) : 30;
  const { data, error } = await supabaseAdmin
    .from("workspace_activity")
    .select("id,actor_id,action,entity_type,entity_id,metadata,created_at")
    .eq("workspace_id", workspaceId)
    .order("created_at", { ascending: false })
    .limit(limit);
  if (error) throw dbError("workspace_activity.list", error);
  const profiles = await getWorkspaceProfileMap((data || []).map((item) => item.actor_id));
  sendJson(res, 200, {
    success: true,
    activity: (data || []).map((item) => ({
      ...item,
      actor_name: profiles.get(item.actor_id)?.name || "Stone",
      actor_avatar_url: profiles.get(item.actor_id)?.avatar_url || null,
    })),
  }, { "Cache-Control": "no-store, private" });
}, { auth: true });

route("GET", "/api/workspaces/notifications", async ({ res, url, user }) => {
  const workspaceId = String(url.searchParams.get("workspace_id") || "").trim();
  if (!workspaceId) throw new HttpError(400, "A workspace id is required.");
  await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin", "Editor", "Viewer"]);
  const { data, error } = await supabaseAdmin
    .from("workspace_notifications")
    .select("id,actor_id,notification_type,entity_type,entity_id,message,read_at,created_at")
    .eq("workspace_id", workspaceId)
    .eq("recipient_id", user.id)
    .order("created_at", { ascending: false })
    .limit(50);
  if (error) throw dbError("workspace_notifications.list", error);
  const profiles = await getWorkspaceProfileMap((data || []).map((item) => item.actor_id));
  sendJson(res, 200, {
    success: true,
    notifications: (data || []).map((item) => ({
      ...item,
      actor_name: profiles.get(item.actor_id)?.name || "Stone",
      actor_avatar_url: profiles.get(item.actor_id)?.avatar_url || null,
    })),
  }, { "Cache-Control": "no-store, private" });
}, { auth: true });

route("PATCH", "/api/workspaces/notifications/read", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "").trim();
  const notificationId = body.notification_id ? String(body.notification_id) : null;
  if (!workspaceId) throw new HttpError(400, "A workspace id is required.");
  await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin", "Editor", "Viewer"]);
  let query = supabaseAdmin.from("workspace_notifications")
    .update({ read_at: new Date().toISOString() })
    .eq("workspace_id", workspaceId)
    .eq("recipient_id", user.id)
    .is("read_at", null);
  if (notificationId) query = query.eq("id", notificationId);
  const { error } = await query;
  if (error) throw dbError("workspace_notifications.read", error);
  sendJson(res, 200, { success: true });
}, { auth: true });

route("PATCH", "/api/workspaces/settings", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "").trim();
  if (!workspaceId || typeof body.require_post_approval !== "boolean") {
    throw new HttpError(400, "A workspace and a valid approval setting are required.");
  }
  await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin"]);
  const { data, error } = await supabaseAdmin
    .from("workspaces")
    .update({ require_post_approval: body.require_post_approval, updated_at: new Date().toISOString() })
    .eq("id", workspaceId)
    .select("id,require_post_approval")
    .maybeSingle();
  if (error) throw dbError("workspaces.settings.update", error);
  if (!data) throw new HttpError(404, "Workspace not found.", "WORKSPACE_NOT_FOUND");
  await writeWorkspaceActivity(workspaceId, user.id, "workspace_approval_setting_updated", "workspace", workspaceId, {
    require_post_approval: data.require_post_approval,
  });
  sendJson(res, 200, { success: true, require_post_approval: data.require_post_approval });
}, { auth: true });

route("POST", "/api/workspaces/avatar", async ({ req, res, user }) => {
  enforce(limiterAccount, `workspace-avatar:${user.id}`);
  let upload;
  try {
    upload = await parseMultipart(req, { fileField: "avatar", maxSize: MAX_AVATAR_SIZE });
  } catch (error) {
    if (error?.code === "FILE_TOO_LARGE") throw new HttpError(400, "Avatar is too large. Maximum size is 2 MB.");
    if (error?.code === "NO_FILE") throw new HttpError(400, "No 'avatar' file was provided.");
    throw new HttpError(400, "Could not read the uploaded team photo.");
  }

  const workspaceId = String(upload.fields?.workspace_id || "").trim();
  if (!workspaceId) throw new HttpError(400, "A workspace id is required.");
  await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin"]);

  const sniffedType = sniffImageType(upload.buffer);
  if (!sniffedType || !ALLOWED_AVATAR_TYPES.includes(sniffedType)) {
    throw new HttpError(400, "Unsupported image format. Use PNG, JPEG, WebP or GIF.");
  }

  const { data: currentWorkspace, error: currentError } = await supabaseAdmin
    .from("workspaces")
    .select("id,avatar_url")
    .eq("id", workspaceId)
    .maybeSingle();
  if (currentError) throw dbError("workspaces.avatar.lookup", currentError);
  if (!currentWorkspace) throw new HttpError(404, "Workspace not found.");

  const storagePath = `workspaces/${workspaceId}/${crypto.randomUUID()}.${AVATAR_EXTENSIONS[sniffedType]}`;
  const { error: storageError } = await supabaseAdmin.storage
    .from(AVATAR_BUCKET)
    .upload(storagePath, upload.buffer, {
      contentType: sniffedType,
      cacheControl: "31536000",
      upsert: false,
    });
  if (storageError) throw storageError;

  const { data: publicUrlData } = supabaseAdmin.storage.from(AVATAR_BUCKET).getPublicUrl(storagePath);
  const avatarUrl = publicUrlData.publicUrl;
  const { data: updatedWorkspace, error: updateError } = await supabaseAdmin
    .from("workspaces")
    .update({ avatar_url: avatarUrl, updated_at: new Date().toISOString() })
    .eq("id", workspaceId)
    .select("id,avatar_url")
    .maybeSingle();

  if (updateError || !updatedWorkspace) {
    await supabaseAdmin.storage.from(AVATAR_BUCKET).remove([storagePath]).catch(() => {});
    if (updateError) throw dbError("workspaces.avatar.update", updateError);
    throw new HttpError(404, "Workspace not found.");
  }

  const previousPath = currentWorkspace.avatar_url
    ? extractAvatarStoragePath(currentWorkspace.avatar_url)
    : null;
  if (previousPath?.startsWith(`workspaces/${workspaceId}/`) && previousPath !== storagePath) {
    const { error: cleanupError } = await supabaseAdmin.storage.from(AVATAR_BUCKET).remove([previousPath]);
    if (cleanupError) console.warn("[workspaces.avatar] Could not remove previous team photo:", cleanupError.message);
  }

  sendJson(res, 200, { success: true, workspace_id: workspaceId, avatar_url: avatarUrl });
}, { auth: true });

route("DELETE", "/api/workspaces/members", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "").trim();
  const memberId = String(body.member_id || "").trim();
  if (!workspaceId || !memberId) throw new HttpError(400, "A workspace and member are required.");
  const actor = await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin"]);
  if (memberId === user.id) throw new HttpError(400, "Use Leave workspace to remove yourself.", "WORKSPACE_SELF_REMOVE_UNSUPPORTED");

  const { data: workspace, error: workspaceError } = await supabaseAdmin
    .from("workspaces").select("id,owner_id").eq("id", workspaceId).maybeSingle();
  if (workspaceError) throw dbError("workspaces.members.remove workspace", workspaceError);
  if (!workspace) throw new HttpError(404, "Workspace not found.", "WORKSPACE_NOT_FOUND");

  const { data: target, error: targetError } = await supabaseAdmin
    .from("workspace_members")
    .select("user_id,role")
    .eq("workspace_id", workspaceId)
    .eq("user_id", memberId)
    .maybeSingle();
  if (targetError) throw dbError("workspace_members.remove lookup", targetError);
  if (!target || target.user_id === workspace.owner_id || target.role === "Owner") {
    throw new HttpError(403, "The workspace owner cannot be removed.", "WORKSPACE_OWNER_PROTECTED");
  }
  if (actor.role === "Admin" && target.role === "Admin") {
    throw new HttpError(403, "Admins can remove Editors and Viewers only.", "WORKSPACE_ROLE_FORBIDDEN");
  }

  const { data: removed, error: removeError } = await supabaseAdmin
    .from("workspace_members")
    .delete()
    .eq("workspace_id", workspaceId)
    .eq("user_id", memberId)
    .select("user_id,role")
    .maybeSingle();
  if (removeError) throw dbError("workspace_members.remove", removeError);
  if (!removed) throw new HttpError(404, "Workspace member not found.", "WORKSPACE_MEMBER_NOT_FOUND");

  const { error: presenceError } = await supabaseAdmin
    .from("workspace_presence").delete().eq("workspace_id", workspaceId).eq("user_id", memberId);
  if (presenceError) console.warn("[workspaces.members.remove] Could not clear presence:", presenceError.message);

  await writeWorkspaceActivity(workspaceId, user.id, "workspace_member_removed", "member", memberId, {
    role: removed.role,
  });
  sendJson(res, 200, { success: true, member_id: memberId });
}, { auth: true });

route("DELETE", "/api/workspaces/invitations", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "").trim();
  const invitationId = String(body.invitation_id || "").trim();
  if (!workspaceId || !invitationId) throw new HttpError(400, "A workspace and invitation are required.");
  const actor = await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin"]);
  const { data: invitation, error: lookupError } = await supabaseAdmin
    .from("workspace_invitations")
    .select("id,role")
    .eq("id", invitationId)
    .eq("workspace_id", workspaceId)
    .is("accepted_at", null)
    .maybeSingle();
  if (lookupError) throw dbError("workspace_invitations.revoke lookup", lookupError);
  if (!invitation) throw new HttpError(404, "Pending invitation not found.", "WORKSPACE_INVITATION_NOT_FOUND");
  if (actor.role === "Admin" && invitation.role === "Admin") {
    throw new HttpError(403, "Admins cannot revoke Admin invitations.", "WORKSPACE_ROLE_FORBIDDEN");
  }
  const { data, error } = await supabaseAdmin
    .from("workspace_invitations")
    .delete()
    .eq("id", invitationId)
    .eq("workspace_id", workspaceId)
    .is("accepted_at", null)
    .select("id,role")
    .maybeSingle();
  if (error) throw dbError("workspace_invitations.revoke", error);
  if (!data) throw new HttpError(404, "Pending invitation not found.", "WORKSPACE_INVITATION_NOT_FOUND");
  await writeWorkspaceActivity(workspaceId, user.id, "workspace_invitation_revoked", "invitation", data.id, {
    role: data.role,
  });
  sendJson(res, 200, { success: true, invitation_id: data.id });
}, { auth: true });

route("POST", "/api/workspaces/transfer-ownership", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "").trim();
  const newOwnerId = String(body.new_owner_id || "").trim();
  if (!workspaceId || !newOwnerId || newOwnerId === user.id) {
    throw new HttpError(400, "A workspace and a different existing member are required.");
  }
  await requireWorkspaceRole(workspaceId, user.id, ["Owner"]);
  const { data: workspace, error: workspaceError } = await supabaseAdmin
    .from("workspaces").select("id,owner_id,name").eq("id", workspaceId).maybeSingle();
  if (workspaceError) throw dbError("workspaces.transfer lookup", workspaceError);
  if (!workspace || workspace.owner_id !== user.id) {
    throw new HttpError(403, "Only the current workspace owner can transfer ownership.", "WORKSPACE_OWNER_REQUIRED");
  }
  const { data: target, error: targetError } = await supabaseAdmin
    .from("workspace_members")
    .select("user_id,role")
    .eq("workspace_id", workspaceId)
    .eq("user_id", newOwnerId)
    .maybeSingle();
  if (targetError) throw dbError("workspace_members.transfer lookup", targetError);
  if (!target || target.role === "Owner") {
    throw new HttpError(400, "The new owner must be an existing workspace member.", "WORKSPACE_TRANSFER_TARGET_INVALID");
  }

  const { error: targetUpdateError } = await supabaseAdmin
    .from("workspace_members").update({ role: "Owner" })
    .eq("workspace_id", workspaceId).eq("user_id", newOwnerId);
  if (targetUpdateError) throw dbError("workspace_members.transfer target", targetUpdateError);

  const { error: actorUpdateError } = await supabaseAdmin
    .from("workspace_members").update({ role: "Admin" })
    .eq("workspace_id", workspaceId).eq("user_id", user.id);
  if (actorUpdateError) {
    await supabaseAdmin.from("workspace_members").update({ role: target.role })
      .eq("workspace_id", workspaceId).eq("user_id", newOwnerId);
    throw dbError("workspace_members.transfer previous owner", actorUpdateError);
  }

  const { error: workspaceUpdateError } = await supabaseAdmin
    .from("workspaces").update({ owner_id: newOwnerId, updated_at: new Date().toISOString() })
    .eq("id", workspaceId).eq("owner_id", user.id);
  if (workspaceUpdateError) {
    await supabaseAdmin.from("workspace_members").update({ role: "Owner" })
      .eq("workspace_id", workspaceId).eq("user_id", user.id);
    await supabaseAdmin.from("workspace_members").update({ role: target.role })
      .eq("workspace_id", workspaceId).eq("user_id", newOwnerId);
    throw dbError("workspaces.transfer update", workspaceUpdateError);
  }

  await writeWorkspaceActivity(workspaceId, user.id, "workspace_ownership_transferred", "workspace", workspaceId, {
    previous_owner_id: user.id,
    new_owner_id: newOwnerId,
  });
  await writeWorkspaceNotifications({
    workspaceId,
    actorId: user.id,
    type: "workspace_ownership_transferred",
    entityType: "workspace",
    entityId: workspaceId,
    message: "You are now the workspace owner.",
    recipientIds: [newOwnerId],
  });
  sendJson(res, 200, { success: true, workspace_id: workspaceId, owner_id: newOwnerId });
}, { auth: true });

route("PATCH", "/api/workspaces/members/role", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "");
  const memberId = String(body.member_id || "");
  const role = String(body.role || "");
  if (!workspaceId || !memberId || !["Admin", "Editor", "Viewer"].includes(role)) {
    throw new HttpError(400, "A workspace, member and valid role are required.");
  }
  const actor = await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin"]);
  const { data: target, error: targetError } = await supabaseAdmin
    .from("workspace_members")
    .select("user_id,role")
    .eq("workspace_id", workspaceId)
    .eq("user_id", memberId)
    .maybeSingle();
  if (targetError) throw dbError("workspace_members.role lookup", targetError);
  if (!target || target.role === "Owner") throw new HttpError(403, "The workspace owner role cannot be changed.", "WORKSPACE_OWNER_PROTECTED");
  if (actor.role === "Admin" && (target.role === "Admin" || role === "Admin")) {
    throw new HttpError(403, "Admins can manage Editors and Viewers only.", "WORKSPACE_ROLE_FORBIDDEN");
  }
  const { error } = await supabaseAdmin
    .from("workspace_members")
    .update({ role })
    .eq("workspace_id", workspaceId)
    .eq("user_id", memberId);
  if (error) throw dbError("workspace_members.role update", error);
  await writeWorkspaceActivity(workspaceId, user.id, "workspace_member_role_updated", "member", memberId, { role });
  await writeWorkspaceNotifications({
    workspaceId,
    actorId: user.id,
    type: "workspace_role_updated",
    entityType: "member",
    entityId: memberId,
    message: "Your workspace role has been updated.",
    recipientIds: [memberId],
  });
  sendJson(res, 200, { success: true, member_id: memberId, role });
}, { auth: true });

route("PATCH", "/api/workspaces/invitations/role", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "");
  const invitationId = String(body.invitation_id || "");
  const role = String(body.role || "");
  if (!workspaceId || !invitationId || !["Admin", "Editor", "Viewer"].includes(role)) {
    throw new HttpError(400, "A workspace, invitation and valid role are required.");
  }
  const actor = await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin"]);
  if (actor.role === "Admin" && role === "Admin") {
    throw new HttpError(403, "Admins cannot grant the Admin role.", "WORKSPACE_ROLE_FORBIDDEN");
  }
  const { data, error } = await supabaseAdmin
    .from("workspace_invitations")
    .update({ role })
    .eq("id", invitationId)
    .eq("workspace_id", workspaceId)
    .is("accepted_at", null)
    .select("id,role")
    .maybeSingle();
  if (error) throw dbError("workspace_invitations.role update", error);
  if (!data) throw new HttpError(404, "Pending invitation not found.", "WORKSPACE_INVITATION_NOT_FOUND");
  await writeWorkspaceActivity(workspaceId, user.id, "workspace_invitation_role_updated", "invitation", data.id, { role: data.role });
  sendJson(res, 200, { success: true, invitation_id: data.id, role: data.role });
}, { auth: true });

route("GET", "/api/workspaces/invitations/incoming", async ({ res, user }) => {
  const email = normalizeEmail(user.email);
  const now = new Date().toISOString();
  const [byInvitee, byAllowed, byLegacy] = await Promise.all([
    supabaseAdmin.from("workspace_invitations")
      .select("id,workspace_id,invitee_emails,allowed_emails,email,role,expires_at,invited_by,accepted_at")
      .contains("invitee_emails", [email]).is("accepted_at", null).gt("expires_at", now),
    supabaseAdmin.from("workspace_invitations")
      .select("id,workspace_id,invitee_emails,allowed_emails,email,role,expires_at,invited_by,accepted_at")
      .contains("allowed_emails", [email]).is("accepted_at", null).gt("expires_at", now),
    supabaseAdmin.from("workspace_invitations")
      .select("id,workspace_id,invitee_emails,allowed_emails,email,role,expires_at,invited_by,accepted_at")
      .eq("email", email).is("accepted_at", null).gt("expires_at", now),
  ]);
  for (const result of [byInvitee, byAllowed, byLegacy]) {
    if (result.error) throw dbError("workspace_invitations.incoming", result.error);
  }
  const unique = new Map();
  for (const row of [...(byInvitee.data || []), ...(byAllowed.data || []), ...(byLegacy.data || [])]) unique.set(row.id, row);
  const rows = [...unique.values()];
  if (!rows.length) {
    sendJson(res, 200, { success: true, invitations: [] }, { "Cache-Control": "no-store, private" });
    return;
  }
  const workspaceIds = [...new Set(rows.map((row) => row.workspace_id))];
  const { data: workspaces, error: workspaceError } = await supabaseAdmin
    .from("workspaces").select("id,name").in("id", workspaceIds);
  if (workspaceError) throw dbError("workspaces.incoming invitations", workspaceError);
  const workspaceById = new Map((workspaces || []).map((workspace) => [workspace.id, workspace]));
  const { data: memberships, error: membershipError } = await supabaseAdmin
    .from("workspace_members").select("workspace_id").eq("user_id", user.id).in("workspace_id", workspaceIds);
  if (membershipError) throw dbError("workspace_members.incoming invitations", membershipError);
  const joined = new Set((memberships || []).map((item) => item.workspace_id));
  const invitations = await Promise.all(rows.filter((row) => !joined.has(row.workspace_id)).map(async (row) => {
    const inviterResult = await supabaseAdmin.auth.admin.getUserById(row.invited_by);
    const inviter = inviterResult?.data?.user;
    const metadata = inviter?.user_metadata || {};
    const inviterName = [metadata.first_name, metadata.last_name].filter(Boolean).join(" ").trim()
      || inviter?.email?.split("@")[0] || "Stone member";
    return {
      id: row.id,
      workspace_id: row.workspace_id,
      workspace_name: workspaceById.get(row.workspace_id)?.name || "Workspace",
      inviter_name: inviterName,
      inviter_email: inviter?.email || null,
      role: row.role,
      expires_at: row.expires_at,
    };
  }));
  sendJson(res, 200, { success: true, invitations }, { "Cache-Control": "no-store, private" });
}, { auth: true });

route("POST", "/api/workspaces/invitations/decline", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const invitationId = String(body.invitation_id || "").trim();
  if (!invitationId) throw new HttpError(400, "An invitation is required.");

  const { data: invitation, error } = await supabaseAdmin
    .from("workspace_invitations")
    .select("id,workspace_id,email,allowed_emails,invitee_emails,expires_at,accepted_at")
    .eq("id", invitationId)
    .maybeSingle();
  if (error) throw dbError("workspace_invitations.decline lookup", error);
  if (!invitation || invitation.accepted_at || new Date(invitation.expires_at).getTime() <= Date.now()) {
    throw new HttpError(404, "This invitation is no longer available.", "WORKSPACE_INVITATION_NOT_FOUND");
  }

  const email = normalizeEmail(user.email);
  const inviteeEmails = Array.isArray(invitation.invitee_emails) ? invitation.invitee_emails : [];
  const allowedEmails = Array.isArray(invitation.allowed_emails) ? invitation.allowed_emails : [];
  const legacyEmail = invitation.email ? normalizeEmail(invitation.email) : "";
  const isRecipient = [...inviteeEmails, ...allowedEmails].some((value) => normalizeEmail(value) === email)
    || legacyEmail === email;
  if (!isRecipient) {
    throw new HttpError(403, "This invitation was not sent to your account.", "WORKSPACE_INVITATION_EMAIL_MISMATCH");
  }

  const membership = await workspaceMembership(invitation.workspace_id, user.id);
  if (membership) {
    throw new HttpError(409, "You are already a member of this workspace.", "WORKSPACE_ALREADY_MEMBER");
  }

  const { data: declined, error: declineError } = await supabaseAdmin
    .from("workspace_invitations")
    .update({
      invitee_emails: inviteeEmails.filter((value) => normalizeEmail(value) !== email),
      allowed_emails: allowedEmails.filter((value) => normalizeEmail(value) !== email),
      ...(legacyEmail === email ? { email: null } : {}),
    })
    .eq("id", invitationId)
    .is("accepted_at", null)
    .select("id")
    .maybeSingle();
  if (declineError) throw dbError("workspace_invitations.decline update", declineError);
  if (!declined) {
    throw new HttpError(409, "This invitation has already been handled.", "WORKSPACE_INVITATION_ALREADY_HANDLED");
  }

  sendJson(res, 200, { success: true, invitation_id: invitationId });
}, { auth: true });

route("POST", "/api/workspaces/invitations/accept-incoming", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const invitationId = String(body.invitation_id || "").trim();
  if (!invitationId) throw new HttpError(400, "An invitation is required.");
  const { data: invitation, error } = await supabaseAdmin
    .from("workspace_invitations")
    .select("id,workspace_id,email,allowed_emails,invitee_emails,role,expires_at,accepted_at,invited_by")
    .eq("id", invitationId).maybeSingle();
  if (error) throw dbError("workspace_invitations.incoming accept lookup", error);
  if (!invitation || invitation.accepted_at || new Date(invitation.expires_at).getTime() <= Date.now()) {
    throw new HttpError(404, "This invitation is no longer available.", "WORKSPACE_INVITATION_NOT_FOUND");
  }
  const email = normalizeEmail(user.email);
  const invitedEmails = [
    ...(Array.isArray(invitation.invitee_emails) ? invitation.invitee_emails : []),
    ...(Array.isArray(invitation.allowed_emails) ? invitation.allowed_emails : []),
    ...(invitation.email ? [invitation.email] : []),
  ].map(normalizeEmail);
  if (!invitedEmails.includes(email)) {
    throw new HttpError(403, "This invitation was sent to a different email address.", "WORKSPACE_INVITATION_EMAIL_MISMATCH");
  }
  const { error: memberError } = await supabaseAdmin.from("workspace_members").insert({
    workspace_id: invitation.workspace_id,
    user_id: user.id,
    role: invitation.role,
    invited_by: invitation.invited_by,
  });
  if (memberError && memberError.code !== "23505") throw dbError("workspace_members.accept incoming", memberError);
  if (!memberError) {
    await writeWorkspaceActivity(invitation.workspace_id, user.id, "workspace_member_joined", "member", user.id, {
      role: invitation.role,
    });
    const { data: teammates, error: teammatesError } = await supabaseAdmin
      .from("workspace_members").select("user_id").eq("workspace_id", invitation.workspace_id).neq("user_id", user.id);
    if (teammatesError) throw dbError("workspace_members.new member notifications", teammatesError);
    await writeWorkspaceNotifications({
      workspaceId: invitation.workspace_id,
      actorId: user.id,
      type: "workspace_member_joined",
      entityType: "member",
      entityId: user.id,
      message: "A new member joined your workspace.",
      recipientIds: (teammates || []).map((member) => member.user_id),
    });
  }
  sendJson(res, 200, { success: true, workspace_id: invitation.workspace_id, role: invitation.role });
}, { auth: true });

route("POST", "/api/workspaces/invitations", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "").trim();
  const emails = Array.isArray(body.emails)
    ? [...new Set(body.emails.map((value) => normalizeEmail(value)).filter((value) => EMAIL_REGEX.test(value)))].slice(0, 20)
    : [];
  const role = ["Admin", "Editor", "Viewer"].includes(body.role) ? body.role : "Editor";
  const access = body.access === "anyone" ? "anyone" : "invited";
  if (!workspaceId || !emails.length) throw new HttpError(400, "A workspace and at least one valid email address are required.");
  await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin"]);

  const { data: workspace, error: workspaceError } = await supabaseAdmin
    .from("workspaces").select("id,name").eq("id", workspaceId).single();
  if (workspaceError || !workspace) throw dbError("workspaces.invitation lookup", workspaceError);

  // Compare against real workspace members, including existing Stone accounts.
  const { data: memberRows, error: membersError } = await supabaseAdmin
    .from("workspace_members")
    .select("user_id")
    .eq("workspace_id", workspaceId);
  if (membersError) throw dbError("workspace_members.invitation duplicate lookup", membersError);

  const memberEmails = new Set();
  await Promise.all((memberRows || []).map(async (member) => {
    const result = await supabaseAdmin.auth.admin.getUserById(member.user_id);
    if (result.error) throw dbError("workspace member profile lookup", result.error);
    const memberEmail = normalizeEmail(result.data?.user?.email);
    if (memberEmail) memberEmails.add(memberEmail);
  }));

  // Pending email recipients are checked separately so a second invite does
  // not create a new token or duplicate activity-log entry.
  const now = new Date().toISOString();
  const { data: pendingRows, error: pendingError } = await supabaseAdmin
    .from("workspace_invitations")
    .select("email,allowed_emails,invitee_emails")
    .eq("workspace_id", workspaceId)
    .is("accepted_at", null)
    .gt("expires_at", now);
  if (pendingError) throw dbError("workspace_invitations.duplicate lookup", pendingError);

  const pendingEmails = new Set();
  (pendingRows || []).forEach((row) => {
    const addresses = [
      ...(Array.isArray(row.invitee_emails) ? row.invitee_emails : []),
      ...(Array.isArray(row.allowed_emails) ? row.allowed_emails : []),
      ...(row.email ? [row.email] : []),
    ];
    addresses.forEach((value) => {
      const normalized = normalizeEmail(value);
      if (normalized) pendingEmails.add(normalized);
    });
  });

  const results = emails.map((email) => ({
    email,
    status: memberEmails.has(email)
      ? "already_member"
      : pendingEmails.has(email)
        ? "already_invited"
        : "invited",
  }));
  const newEmails = results.filter((item) => item.status === "invited").map((item) => item.email);

  if (!newEmails.length) {
    sendJson(res, 200, {
      success: true,
      workspace,
      invite_url: null,
      invitations: [],
      results,
    }, { "Cache-Control": "no-store, private" });
    return;
  }

  const token = crypto.randomBytes(32).toString("base64url");
  const { data, error } = await supabaseAdmin
    .from("workspace_invitations")
    .insert({
      workspace_id: workspaceId,
      email: null,
      allowed_emails: access === "invited" ? newEmails : [],
      invitee_emails: newEmails,
      role,
      token_hash: sha256(token),
      invited_by: user.id,
      expires_at: iso(Date.now() + 7 * 24 * 60 * 60 * 1000),
    })
    .select("id,role,expires_at")
    .single();
  if (error) throw dbError("workspace_invitations.create", error);

  const inviteUrl = APP_URL + "/#/invite?token=" + encodeURIComponent(token);
  const invitations = [{ ...data, invite_url: inviteUrl }];
  await writeWorkspaceActivity(workspaceId, user.id, "workspace_invitations_sent", "invitation", data.id, {
    role,
    invitee_count: newEmails.length,
  });
  sendJson(res, 201, {
    success: true,
    workspace,
    invite_url: inviteUrl,
    invitations,
    results,
  });
}, { auth: true });

route("POST", "/api/workspaces/invitations/accept", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const token = String(body.token || "").trim();
  if (!token || token.length > 256) throw new HttpError(400, "A valid invitation token is required.");
  const { data: invitation, error } = await supabaseAdmin
    .from("workspace_invitations")
    .select("id,workspace_id,email,allowed_emails,role,expires_at,accepted_at,invited_by")
    .eq("token_hash", sha256(token))
    .maybeSingle();
  if (error) throw dbError("workspace_invitations.lookup", error);
  // A workspace invitation link is reusable by every authorized invitee.
  // Membership uniqueness prevents the same account from being added twice.
  if (!invitation || new Date(invitation.expires_at).getTime() <= Date.now()) {
    throw new HttpError(400, "This invitation is invalid or expired.", "WORKSPACE_INVITATION_INVALID");
  }
  const allowedEmails = Array.isArray(invitation.allowed_emails)
    ? invitation.allowed_emails.map(normalizeEmail)
    : invitation.email ? [normalizeEmail(invitation.email)] : [];
  if (allowedEmails.length && !allowedEmails.includes(normalizeEmail(user.email))) {
    throw new HttpError(403, "This invitation was sent to a different email address.", "WORKSPACE_INVITATION_EMAIL_MISMATCH");
  }
  const { error: memberError } = await supabaseAdmin
    .from("workspace_members")
    .insert({
      workspace_id: invitation.workspace_id,
      user_id: user.id,
      role: invitation.role,
      invited_by: invitation.invited_by,
    });
  if (memberError && memberError.code !== "23505") {
    throw dbError("workspace_members.accept", memberError);
  }
  if (!memberError) {
    await writeWorkspaceActivity(invitation.workspace_id, user.id, "workspace_member_joined", "member", user.id, {
      role: invitation.role,
    });
    const { data: teammates, error: teammatesError } = await supabaseAdmin
      .from("workspace_members").select("user_id").eq("workspace_id", invitation.workspace_id).neq("user_id", user.id);
    if (teammatesError) throw dbError("workspace_members.new member notifications", teammatesError);
    await writeWorkspaceNotifications({
      workspaceId: invitation.workspace_id,
      actorId: user.id,
      type: "workspace_member_joined",
      entityType: "member",
      entityId: user.id,
      message: "A new member joined your workspace.",
      recipientIds: (teammates || []).map((member) => member.user_id),
    });
  }
  sendJson(res, 200, { success: true, workspace_id: invitation.workspace_id, role: memberError?.code === "23505" ? "Existing member" : invitation.role });
}, { auth: true });

// ============================================================
// ROUTES — HEALTH
// ============================================================
route("GET", "/api/health", ({ res }) => {
  sendJson(res, 200, {
    success: true,
    server: "Stone",
    supabase: true,
    stripe: Boolean(stripe),
    tiktok: tiktokEnabled ? { enabled: true, ...tiktokCapabilities() } : { enabled: false },
    pinterest: pinterestUsable,
    youtube: youtubeEnabled,
    googledrive: gdriveEnabled,
    googlephotos: gphotosEnabled,
    canva: canvaEnabled,
    dropbox: dropboxEnabled,
    instagram: instagramEnabled,
    threads: threadsEnabled,
    tags: true,
    groups: true,
    saved_replies: true,
    posts: true,
  });
});

// ============================================================
// ROUTES — AUTH
// ============================================================
route("POST", "/api/auth/signup", async ({ req, res }) => {
  const body = await getJsonBody(req);
  const email = normalizeEmail(body.email);
  const password = String(body.password || "");
  const firstName = String(body.firstName ?? body.first_name ?? "").trim();
  const lastName = String(body.lastName ?? body.last_name ?? "").trim();
  if (!email || !password) throw new HttpError(400, "Email and password are required");
  if (email.length > 254 || !EMAIL_REGEX.test(email)) throw new HttpError(400, "Invalid email address");
  if (password.length < 8) throw new HttpError(400, "Password must contain at least 8 characters");
  if (password.length > 128) throw new HttpError(400, "Password must contain at most 128 characters");
  enforce(limiterAccount, `signup:${email}`);
  const { data, error } = await supabase.auth.signUp({
    email,
    password,
    options: {
      data: { first_name: firstName.slice(0, 100), last_name: lastName.slice(0, 100) },
    },
  });
  if (error) throw new HttpError(error.status === 429 ? 429 : 400, error.message);
  sendJson(res, 201, {
    success: true,
    user: data.user ? formatUser(data.user) : null,
    session: sessionPayload(data.session),
    mfa_enabled: false,
    mfa_required: false,
    aal: data.session ? getTokenAal(data.session.access_token) : null,
    message: data.session
      ? "Account created successfully"
      : "Account created. Check your email to confirm your account.",
  });
});

route("POST", "/api/auth/login", async ({ req, res }) => {
  const body = await getJsonBody(req);
  const email = typeof body.email === "string" ? normalizeEmail(body.email) : "";
  const password = typeof body.password === "string" ? body.password : "";
  if (!email || email.length > 254 || !EMAIL_REGEX.test(email) || !password || password.length > 128) {
    throw new HttpError(400, "Email and password are required");
  }
  const attemptKey = authAttemptKey("email", email, getClientIp(req));
  await checkAuthAttemptLimit(attemptKey);
  const { data, error } = await supabase.auth.signInWithPassword({ email, password });
  if (error) {
    if (error.status === 429) {
      throw authAttemptRateLimitError(60);
    }
    if (error.status >= 500) throw dbError("auth.signInWithPassword", error);
    if (error.code === "email_not_confirmed" || String(error.message || "").toLowerCase().includes("not confirmed")) {
      throw new HttpError(403, "Please verify your email address before signing in. Check your inbox for the confirmation link.", "EMAIL_NOT_CONFIRMED");
    }
    await recordAuthAttemptFailure(attemptKey);
    throw new HttpError(401, "Invalid email or password", "INVALID_CREDENTIALS");
  }
  await resetAuthAttemptFailures(attemptKey);
  const hasVerifiedMfa = userHasVerifiedMfa(data.user);
  const sessionAal = data.session ? getTokenAal(data.session.access_token) : null;
  const mfaRequired = hasVerifiedMfa && sessionAal === "aal1";
  sendJson(res, 200, {
    success: true,
    user: data.user ? formatUser(data.user) : null,
    session: sessionPayload(data.session),
    mfa_enabled: hasVerifiedMfa,
    mfa_required: mfaRequired,
    aal: sessionAal,
  });
});

route("POST", "/api/auth/check-verification", async ({ req, res }) => {
  const body = await getJsonBody(req);
  const email = normalizeEmail(body.email);
  const password = String(body.password || "");
  if (!email || !password) throw new HttpError(400, "Email and password are required");
  enforce(limiterAccount, `login:${email}`);
  const { data, error } = await supabase.auth.signInWithPassword({ email, password });
  if (error) {
    const notConfirmed =
      error.code === "email_not_confirmed" ||
      error.message.toLowerCase().includes("not confirmed");
    if (notConfirmed) {
      sendJson(res, 200, { success: true, verified: false });
      return;
    }
    throw new HttpError(401, "Invalid login credentials", "INVALID_CREDENTIALS");
  }
  const hasVerifiedMfa = userHasVerifiedMfa(data.user);
  const sessionAal = data.session ? getTokenAal(data.session.access_token) : null;
  sendJson(res, 200, {
    success: true,
    verified: Boolean(data.user?.email_confirmed_at),
    // Cette route vérifie l'adresse email ; elle ne doit pas ouvrir une session persistante.
    session: data.session ? { access_token: data.session.access_token } : null,
    mfa_enabled: hasVerifiedMfa,
    mfa_required: hasVerifiedMfa && sessionAal === "aal1",
    aal: sessionAal,
  });
});

route("POST", "/api/auth/forgot-password", async ({ req, res, requestId }) => {
  const body = await getJsonBody(req);
  const email = normalizeEmail(body.email);
  if (!email || email.length > 254 || !EMAIL_REGEX.test(email)) {
    throw new HttpError(400, "Enter a valid email address.", "INVALID_EMAIL");
  }
  enforce(limiterPasswordReset, `forgot:${email}`);
  const { error } = await supabase.auth.resetPasswordForEmail(email, {
    redirectTo: PASSWORD_RESET_REDIRECT_URL,
  });
  if (error) {
    if (error.status === 429) throw new HttpError(429, "Too many requests. Please try again later.", "RATE_LIMITED");
    console.error(`[${requestId}] forgot-password: ${error.status || ""} ${error.message}`);
  }
  sendJson(res, 200, {
    success: true,
    message: "If an account exists for this email, a password reset link has been sent.",
  });
});

route("POST", "/api/auth/reset-password", async ({ req, res, requestId }) => {
  const body = await getJsonBody(req);
  const password = String(body.password ?? body.newPassword ?? body.new_password ?? "");
  const accessToken = String(body.accessToken ?? body.access_token ?? "").trim();
  const tokenHash = String(body.tokenHash ?? body.token_hash ?? "").trim();
  if (!password) throw new HttpError(400, "A new password is required");
  if (password.length < 8) throw new HttpError(400, "Password must contain at least 8 characters");
  if (password.length > 128) throw new HttpError(400, "Password must contain at most 128 characters");
  if (!accessToken && !tokenHash) throw new HttpError(400, "Missing recovery token", "RECOVERY_TOKEN_MISSING");
  const invalidLink = () =>
    new HttpError(401, "This reset link is invalid or has expired. Request a new one.", "INVALID_RESET_TOKEN");
  let user = null;
  let sessionToken = null;
  if (tokenHash) {
    if (tokenHash.length > 512) throw invalidLink();
    const { data, error } = await supabase.auth.verifyOtp({ token_hash: tokenHash, type: "recovery" });
    if (error || !data?.user || !data?.session) throw invalidLink();
    user = data.user;
    sessionToken = data.session.access_token;
  } else {
    if (accessToken.length > 4096) throw invalidLink();
    if (!isRecoverySessionToken(accessToken)) throw invalidLink();
    const { data: { user: found }, error } = await supabase.auth.getUser(accessToken);
    if (error || !found) throw invalidLink();
    user = found;
    sessionToken = accessToken;
  }
  enforce(limiterAccount, `reset:${user.id}`);
  const { error: updateError } = await adminUpdateUser(user.id, { password });
  if (updateError) {
    if (updateError.code === "same_password" || updateError.code === "weak_password") {
      throw new HttpError(400, updateError.message || "This password cannot be used.", updateError.code);
    }
    throw dbError("auth.admin.updateUserById(password)", updateError);
  }
  try {
    await supabaseAdmin.auth.admin.signOut(sessionToken, "global");
  } catch (signOutError) {
    console.warn(`[${requestId}] reset-password: session revoke failed:`, signOutError?.message || signOutError);
  }
  authCacheInvalidateUser(user.id);
  sendJson(res, 200, { success: true, message: "Password updated successfully. You can now sign in." });
});

function registerOAuthLoginRoute(provider, extraOptions) {
  route("POST", `/api/auth/${provider}/url`, async ({ req, res }) => {
    const body = await getJsonBody(req).catch(() => ({}));
    const redirectTo = sanitizeRedirectTo(body.redirectTo);
    const { data, error } = await supabaseOAuth.auth.signInWithOAuth({
      provider,
      options: { redirectTo, skipBrowserRedirect: true, ...extraOptions },
    });
    if (error || !data?.url) throw error || new Error(`${provider}/url: no URL returned`);
    sendJson(res, 200, { success: true, url: data.url });
  });
}

registerOAuthLoginRoute("google", {
  queryParams: { access_type: "offline", prompt: "select_account" },
});
registerOAuthLoginRoute("github", { scopes: "read:user user:email" });

route("POST", "/api/auth/logout", async ({ req, res }) => {
  const authorization = req.headers.authorization || "";
  const token = authorization.replace(/^Bearer\s+/i, "").trim();
  if (token && token.length <= 4096) {
    const cachedUser = authCacheGet(token);
    try {
      await supabaseAdmin.auth.admin.signOut(token, "local");
    } catch (error) {
      console.warn("Logout revoke failed:", error?.message || error);
    }
    if (cachedUser) authCacheInvalidateUser(cachedUser.id);
  }
  sendJson(res, 200, { success: true }, {
    "Set-Cookie": clearRefreshCookieHeader(),
  });
});

route("POST", "/api/auth/sessions/revoke-others", async ({ res, user, token }) => {
  const { error } = await supabaseAdmin.auth.admin.signOut(token, "others");
  if (error) throw dbError("auth.admin.signOut(others)", error);
  authCacheInvalidateUser(user.id);
  sendJson(res, 200, { success: true });
}, { auth: true });

route("POST", "/api/auth/refresh", async ({ req, res }) => {
  const body = await getJsonBody(req);
  // Accepte les anciennes sessions via body et les nouvelles via cookie HttpOnly.
  const refreshToken = String(
    body.refreshToken || body.refresh_token ||
    readRequestCookie(req, REFRESH_COOKIE_NAME) || ""
  );

  if (!refreshToken || refreshToken.length > 4096) {
    sendJson(res, 401, {
      success: false,
      error: "No active session",
      code: "NO_REFRESH_TOKEN",
    }, { "Set-Cookie": clearRefreshCookieHeader() });
    return;
  }

  const { data, error } = await withLock(`auth-refresh:${sha256(refreshToken)}`, () =>
    supabase.auth.refreshSession({ refresh_token: refreshToken })
  );
  if (error || !data.session) {
    sendJson(res, 401, {
      success: false,
      error: "Invalid or expired refresh token",
      code: "INVALID_REFRESH_TOKEN",
    }, { "Set-Cookie": clearRefreshCookieHeader() });
    return;
  }
  if (data.user) authCacheSet(data.session.access_token, data.user);
  sendJson(res, 200, {
    success: true,
    session: sessionPayload(data.session),
    aal: getTokenAal(data.session.access_token),
  });
});

route("POST", "/api/auth/resend-verification", async ({ res, user }) => {
  if (user.email_confirmed_at) throw new HttpError(400, "This email is already verified");
  if (!user.email) throw new HttpError(400, "No email associated with this account");
  enforce(limiterAccount, `resend:${user.id}`);
  const { error } = await supabase.auth.resend({ type: "signup", email: user.email });
  if (error) throw error;
  sendJson(res, 200, { success: true, message: "Verification email sent" });
}, { auth: true });

// ============================================================
// ROUTES — MFA (proxy complet)
// ============================================================
route("GET", "/api/auth/mfa/status", async ({ res, user, token }) => {
  const factors = verifiedFactorsOf(user).filter(isTotp);
  const aal = getTokenAal(token) || "aal1";
  const hasMfa = factors.length > 0;
  const verifiedSession = await hasVerifiedMfaSession(user.id, getTokenSessionId(token));
  const requiresChallenge = hasMfa && aal !== "aal2" && !verifiedSession;
  sendJson(res, 200, {
    success: true,
    aal,
    next_aal: requiresChallenge ? "aal2" : aal,
    mfa_enabled: hasMfa,
    requires_challenge: requiresChallenge,
    factors: factors.map(toPublicFactor),
  });
}, { auth: true });

route("GET", "/api/mfa/factors", ({ res, url, user }) => {
  const includeUnverified = url.searchParams.get("status") === "all";
  const factors = (Array.isArray(user.factors) ? user.factors : [])
    .filter(
      (f) =>
        isTotp(f) &&
        (f.status === "verified" || (includeUnverified && f.status === "unverified"))
    )
    .map(toPublicFactor);
  sendJson(res, 200, { success: true, factors });
}, { auth: true });

route("GET", "/api/mfa/recovery-codes", async ({ res, user }) => {
  const batch = await getLatestRecoveryCodeBatch(user.id);
  const remaining = batch
    ? await getRemainingRecoveryCodeCount(user.id, batch.batch_id)
    : 0;
  sendJson(res, 200, {
    success: true,
    remaining,
    generatedAt: batch?.created_at || null,
  });
}, { auth: true });

route("POST", "/api/mfa/recovery-codes", async ({ res, user, token }) => {
  await requireAal2(user, token);
  if (!userHasVerifiedMfa(user)) {
    throw new HttpError(400, "Enable an authenticator before generating recovery codes");
  }
  const codes = Array.from({ length: 10 }, generateRecoveryCode);
  const hashes = codes.map((code) => recoveryCodeHash(code.replace("-", "")));
  const batchId = crypto.randomUUID();
  await replaceRecoveryCodeBatch(user.id, batchId, hashes);
  sendSecurityEmail(user.id, "recovery_codes_regenerated", { count: codes.length });
  sendJson(res, 200, { success: true, codes });
}, { auth: true });

route("POST", "/api/mfa/recovery-codes/verify", async ({ req, res, user, token }) => {
  const body = await getJsonBody(req);
  if (typeof body.code !== "string" || body.code.length > 32) {
    throw new HttpError(400, "Invalid or already used recovery code", "INVALID_RECOVERY_CODE");
  }
  const normalizedCode = body.code.toUpperCase().replace(/[\s-]/g, "");
  if (!/^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{10}$/.test(normalizedCode)) {
    throw new HttpError(400, "Invalid or already used recovery code", "INVALID_RECOVERY_CODE");
  }
  const attemptKey = authAttemptKey("user", user.id, "-");
  await checkAuthAttemptLimit(attemptKey);
  const sessionId = getTokenSessionId(token);
  if (!sessionId) throw new HttpError(401, "Invalid session", "INVALID_SESSION");
  const batch = await getLatestRecoveryCodeBatch(user.id);
  const invalidCode = async () => {
    await recordAuthAttemptFailure(attemptKey);
    throw new HttpError(400, "Invalid or already used recovery code", "INVALID_RECOVERY_CODE");
  };
  if (!batch) return invalidCode();
  const { data: recoveryCodes, error: listError } = await supabaseAdmin
    .from("mfa_recovery_codes")
    .select("code_hash")
    .eq("user_id", user.id)
    .eq("batch_id", batch.batch_id);
  if (listError) throw dbError("mfa_recovery_codes.lookup", listError);
  if (!Array.isArray(recoveryCodes)) {
    throw dbError("mfa_recovery_codes.lookup", new Error("Invalid row list"));
  }
  const candidateHash = recoveryCodeHash(normalizedCode);
  const candidateBuffer = Buffer.from(candidateHash, "hex");
  let matchedHash = null;
  for (const row of recoveryCodes.length
    ? recoveryCodes
    : [{ code_hash: "0".repeat(64) }]) {
    const storedBuffer = Buffer.from(row.code_hash, "hex");
    const matches =
      storedBuffer.length === candidateBuffer.length &&
      crypto.timingSafeEqual(storedBuffer, candidateBuffer);
    if (matches) matchedHash = row.code_hash;
  }
  if (!matchedHash) return invalidCode();
  const now = new Date();
  const expiresAt = new Date(
    now.getTime() + MFA_VERIFIED_SESSION_TTL_MINUTES * 60_000
  ).toISOString();
  const { data: consumed, error: consumeError } = await supabaseAdmin.rpc(
    "mfa_recovery_consume_code",
    {
      p_user_id: user.id,
      p_batch_id: batch.batch_id,
      p_code_hash: matchedHash,
      p_session_id: sessionId,
      p_verified_at: now.toISOString(),
      p_expires_at: expiresAt,
    }
  );
  if (consumeError) throw dbError("mfa_recovery_consume_code", consumeError);
  const result = Array.isArray(consumed) ? consumed[0] : null;
  if (!result) return invalidCode();
  const remaining = Number(result.remaining);
  if (!Number.isSafeInteger(remaining) || remaining < 0) {
    throw dbError("mfa_recovery_consume_code", new Error("Invalid remaining count"));
  }
  await resetAuthAttemptFailures(attemptKey);
  sendSecurityEmail(user.id, "recovery_code_used", { remaining });
  sendJson(res, 200, {
    success: true,
    session: { access_token: token },
    remaining,
  });
}, { auth: true });

route("POST", "/api/mfa/passkeys/register/options", async ({ req, res, user, token }) => {
  requireTotpForPasskey(user);
  await requireAal2(user, token);
  const body = await getJsonBody(req).catch(() => ({}));
  const attachment =
    body.attachment === "platform" || body.attachment === "cross-platform"
      ? body.attachment
      : undefined;
  const sessionId = getTokenSessionId(token);
  if (!sessionId) throw new HttpError(401, "Invalid session", "INVALID_SESSION");
  const credentials = await getWebAuthnCredentials(user.id);
  const displayName = [
    user.user_metadata?.first_name,
    user.user_metadata?.last_name,
  ]
    .filter((part) => typeof part === "string" && part.trim())
    .join(" ")
    .slice(0, 64);
  const options = await generateRegistrationOptions({
    rpName: WEBAUTHN_RP_NAME,
    rpID: WEBAUTHN_RP_ID,
    userName: (user.email || user.id).slice(0, 64),
    userID: Buffer.from(user.id, "utf8"),
    userDisplayName: (displayName || user.email || "Stone user").slice(0, 64),
    timeout: 5 * 60 * 1000,
    attestationType: "none",
    excludeCredentials: credentials.map((credential) => ({
      id: credential.credential_id,
      transports: normalizedWebAuthnTransports(credential.transports),
    })),
    authenticatorSelection: {
      residentKey: "required",
      userVerification: "required",
      ...(attachment ? { authenticatorAttachment: attachment } : {}),
    },
  });
  await createWebAuthnChallenge(user.id, sessionId, "register", options.challenge);
  sendJson(res, 200, { success: true, options });
}, { auth: true });

route("POST", "/api/mfa/passkeys/register/verify", async ({ req, res, user, token }) => {
  requireTotpForPasskey(user);
  await requireAal2(user, token);
  const body = await getJsonBody(req);
  validateWebAuthnResponse(body.response);
  if (
    body.name !== undefined &&
    (typeof body.name !== "string" ||
      body.name.trim().length === 0 ||
      body.name.trim().length > 100 ||
      /[\u0000-\u001f\u007f]/.test(body.name))
  ) {
    throw new HttpError(400, "Invalid passkey name", "INVALID_PASSKEY_NAME");
  }
  const sessionId = getTokenSessionId(token);
  if (!sessionId) throw new HttpError(401, "Invalid session", "INVALID_SESSION");
  const challenge = await consumeWebAuthnChallenge(user.id, sessionId, "register");
  let verification;
  try {
    verification = await verifyRegistrationResponse({
      response: body.response,
      expectedChallenge: challenge,
      expectedOrigin: WEBAUTHN_ORIGIN,
      expectedRPID: WEBAUTHN_RP_ID,
      requireUserVerification: true,
    });
  } catch (error) {
    console.error("[webauthn] registration verification failed:", error?.name || "Error");
    throw new HttpError(400, "Invalid WebAuthn response", "INVALID_WEBAUTHN_RESPONSE");
  }
  const credential = verification.registrationInfo?.credential;
  if (
    !verification.verified ||
    !credential ||
    typeof credential.id !== "string" ||
    credential.id !== body.response.id ||
    credential.id.length < 1 ||
    credential.id.length > 2048 ||
    !(credential.publicKey instanceof Uint8Array) ||
    credential.publicKey.length === 0 ||
    !Number.isSafeInteger(credential.counter) ||
    credential.counter < 0
  ) {
    throw new HttpError(400, "Invalid WebAuthn response", "INVALID_WEBAUTHN_RESPONSE");
  }
  const name = body.name?.trim() || "Passkey";
  const { data, error } = await supabaseAdmin
    .from("webauthn_credentials")
    .insert({
      user_id: user.id,
      credential_id: credential.id,
      public_key: Buffer.from(credential.publicKey).toString("base64url"),
      counter: credential.counter,
      transports: normalizedWebAuthnTransports(credential.transports),
      name,
    })
    .select("id,created_at")
    .single();
  if (error) throw dbError("webauthn_credentials.insert", error);
  sendSecurityEmail(user.id, "authenticator_added", { factorType: "passkey" });
  sendJson(res, 200, {
    success: true,
    passkey: { id: data.id, name, createdAt: data.created_at },
  });
}, { auth: true });

route("GET", "/api/mfa/passkeys", async ({ res, user }) => {
  const credentials = await getWebAuthnCredentials(user.id);
  sendJson(res, 200, {
    success: true,
    passkeys: credentials.map((credential) => ({
      id: credential.id,
      name: credential.name,
      createdAt: credential.created_at,
      lastUsedAt: credential.last_used_at,
    })),
  });
}, { auth: true });

route("DELETE", "/api/mfa/passkeys", async ({ res, url, user, token }) => {
  await requireAal2(user, token);
  const id = url.searchParams.get("id");
  if (
    !id ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id)
  ) {
    throw new HttpError(400, "Invalid passkey id", "INVALID_PASSKEY_ID");
  }
  const { data, error } = await supabaseAdmin
    .from("webauthn_credentials")
    .delete()
    .eq("id", id)
    .eq("user_id", user.id)
    .select("id")
    .maybeSingle();
  if (error) throw dbError("webauthn_credentials.delete", error);
  if (!data) throw new HttpError(404, "Passkey not found", "PASSKEY_NOT_FOUND");
  sendJson(res, 200, { success: true });
}, { auth: true });

route("POST", "/api/mfa/passkeys/authenticate/options", async ({ res, user, token }) => {
  requireTotpForPasskey(user);
  const sessionId = getTokenSessionId(token);
  if (!sessionId) throw new HttpError(401, "Invalid session", "INVALID_SESSION");
  const credentials = await getWebAuthnCredentials(user.id);
  if (credentials.length === 0) {
    throw new HttpError(400, "No passkeys are registered", "NO_PASSKEYS");
  }
  const options = await generateAuthenticationOptions({
    rpID: WEBAUTHN_RP_ID,
    allowCredentials: credentials.map((credential) => ({
      id: credential.credential_id,
      transports: normalizedWebAuthnTransports(credential.transports),
    })),
    timeout: 5 * 60 * 1000,
    userVerification: "required",
  });
  await createWebAuthnChallenge(user.id, sessionId, "authenticate", options.challenge);
  sendJson(res, 200, { success: true, options });
}, { auth: true });

route("POST", "/api/mfa/passkeys/authenticate/verify", async ({ req, res, user, token }) => {
  requireTotpForPasskey(user);
  const body = await getJsonBody(req);
  validateWebAuthnResponse(body.response);
  const sessionId = getTokenSessionId(token);
  if (!sessionId) throw new HttpError(401, "Invalid session", "INVALID_SESSION");
  const challenge = await consumeWebAuthnChallenge(user.id, sessionId, "authenticate");
  const { data: credential, error: lookupError } = await supabaseAdmin
    .from("webauthn_credentials")
    .select("id,credential_id,public_key,counter,transports")
    .eq("user_id", user.id)
    .eq("credential_id", body.response.id)
    .maybeSingle();
  if (lookupError) throw dbError("webauthn_credentials.lookup", lookupError);
  if (!credential) {
    throw new HttpError(400, "Invalid WebAuthn response", "INVALID_WEBAUTHN_RESPONSE");
  }
  const currentCounter = Number(credential.counter);
  if (
    !Number.isSafeInteger(currentCounter) ||
    currentCounter < 0 ||
    typeof credential.public_key !== "string" ||
    !/^[A-Za-z0-9_-]+$/.test(credential.public_key)
  ) {
    throw dbError("webauthn_credentials.lookup", new Error("Invalid credential data"));
  }
  let verification;
  try {
    verification = await verifyAuthenticationResponse({
      response: body.response,
      expectedChallenge: challenge,
      expectedOrigin: WEBAUTHN_ORIGIN,
      expectedRPID: WEBAUTHN_RP_ID,
      requireUserVerification: true,
      credential: {
        id: credential.credential_id,
        publicKey: Buffer.from(credential.public_key, "base64url"),
        counter: currentCounter,
        transports: normalizedWebAuthnTransports(credential.transports),
      },
    });
  } catch (error) {
    console.error("[webauthn] authentication verification failed:", error?.name || "Error");
    throw new HttpError(400, "Invalid WebAuthn response", "INVALID_WEBAUTHN_RESPONSE");
  }
  if (
    !verification.verified ||
    verification.authenticationInfo.credentialID !== credential.credential_id ||
    !Number.isSafeInteger(verification.authenticationInfo.newCounter) ||
    verification.authenticationInfo.newCounter < currentCounter
  ) {
    throw new HttpError(400, "Invalid WebAuthn response", "INVALID_WEBAUTHN_RESPONSE");
  }
  const now = new Date().toISOString();
  const { data: updatedCredential, error: updateError } = await supabaseAdmin
    .from("webauthn_credentials")
    .update({
      counter: verification.authenticationInfo.newCounter,
      last_used_at: now,
    })
    .eq("id", credential.id)
    .eq("counter", currentCounter)
    .select("id")
    .maybeSingle();
  if (updateError) throw dbError("webauthn_credentials.update_counter", updateError);
  if (!updatedCredential) {
    throw new HttpError(400, "Invalid WebAuthn response", "INVALID_WEBAUTHN_RESPONSE");
  }
  await recordVerifiedMfaSession(user.id, sessionId, "passkey");
  sendJson(res, 200, { success: true, session: { access_token: token } });
}, { auth: true });

route("POST", "/api/mfa/enroll", async ({ res, user, token }) => {
  if (userHasVerifiedMfa(user)) await requireAal2(user, token);
  enforce(limiterAccount, `mfa-enroll:${user.id}`);
  const stale = (Array.isArray(user.factors) ? user.factors : []).filter(
    (f) => isTotp(f) && f.status === "unverified"
  );
  for (const f of stale) {
    try {
      await supabaseAuthRequest(`/factors/${encodeURIComponent(f.id)}`, {
        method: "DELETE",
        token,
      });
    } catch (e) {
      console.warn("[mfa] purge stale factor failed:", e.message);
    }
  }
  const data = await supabaseAuthRequest("/factors", {
    method: "POST",
    token,
    json: {
      factor_type: "totp",
      friendly_name: `Authenticator ${Date.now()}`,
    },
  });
  authCacheInvalidateUser(user.id);
  const factorId = data?.id;
  const qrCode = data?.totp?.qr_code;
  const secret = data?.totp?.secret;
  if (!factorId) {
    throw new HttpError(502, "Supabase did not return a factor id", "MFA_ENROLL_NO_FACTOR");
  }
  if (!qrCode || !secret) {
    throw new HttpError(502, "Supabase did not return TOTP credentials", "MFA_ENROLL_INCOMPLETE");
  }
  sendJson(res, 200, {
    success: true,
    factorId,
    qrCode,
    secret,
  });
}, { auth: true });

route("POST", "/api/mfa/enroll/verify", async ({ req, res, user, token }) => {
  const body = await getJsonBody(req);
  const factorId = typeof body.factorId === "string" ? body.factorId.trim() : "";
  const code = typeof body.code === "string" ? body.code : "";
  if (!factorId || factorId.length > 128) throw new HttpError(400, "Missing factorId");
  if (!/^\d{6,8}$/.test(code)) throw new HttpError(400, "Invalid code", "INVALID_CODE");
  const attemptKey = authAttemptKey("user", user.id, "-");
  await checkAuthAttemptLimit(attemptKey);
  const alreadyHadAuthenticator = userHasVerifiedMfa(user);
  const session = await verifyMfaCodeWithAttempts(factorId, code, token, attemptKey);
  authCacheInvalidateUser(user.id);
  sendSecurityEmail(
    user.id,
    alreadyHadAuthenticator ? "authenticator_added" : "mfa_activated",
    { factorType: "totp" }
  );
  sendJson(res, 200, {
    success: true,
    session: {
      access_token: session.access_token,
      refresh_token: session.refresh_token,
    },
  });
}, { auth: true });

route("POST", "/api/mfa/verify", async ({ req, res, user, token }) => {
  const body = await getJsonBody(req);
  let factorId = typeof body.factorId === "string" ? body.factorId.trim() : "";
  const code = typeof body.code === "string" ? body.code : "";
  if (!/^\d{6,8}$/.test(code)) throw new HttpError(400, "Invalid code", "INVALID_CODE");
  if (factorId.length > 128) throw new HttpError(400, "Invalid factorId", "INVALID_FACTOR_ID");
  if (!factorId) {
    const first = (Array.isArray(user.factors) ? user.factors : []).find(
      (f) => isTotp(f) && f.status === "verified"
    );
    if (!first) throw new HttpError(400, "No authenticator found", "NO_MFA_FACTOR");
    factorId = first.id;
  }
  const attemptKey = authAttemptKey("user", user.id, "-");
  await checkAuthAttemptLimit(attemptKey);
  const session = await verifyMfaCodeWithAttempts(factorId, code, token, attemptKey);
  sendJson(res, 200, {
    success: true,
    session: {
      access_token: session.access_token,
      refresh_token: session.refresh_token,
    },
  });
}, { auth: true });

route("DELETE", "/api/mfa/factors", async ({ res, url, user, token }) => {
  const factorId = url.searchParams.get("factorId");
  if (!factorId || factorId.length > 128) throw new HttpError(400, "Missing factorId");
  const factor = (Array.isArray(user.factors) ? user.factors : []).find(
    (f) => f.id === factorId
  );
  if (!factor) throw new HttpError(404, "Factor not found", "FACTOR_NOT_FOUND");
  const verifiedTotpCount = verifiedFactorsOf(user).filter(isTotp).length;
  if (factor.status === "verified") {
    await requireAal2(user, token);
  }
  await supabaseAuthRequest(`/factors/${encodeURIComponent(factorId)}`, {
    method: "DELETE",
    token,
  });
  authCacheInvalidateUser(user.id);
  if (factor.status === "verified" && verifiedTotpCount === 1) {
    sendSecurityEmail(user.id, "mfa_disabled", { factorType: "totp" });
  }
  sendJson(res, 200, { success: true });
}, { auth: true });

// ============================================================
// ROUTES — TAGS
// ============================================================
function parseTagInput(body) {
  const name = String(body.name ?? "").trim();
  if (!name) {
    throw new HttpError(400, "Tag name is required", "TAG_NAME_REQUIRED");
  }
  if (name.length > TAG_NAME_MAX) {
    throw new HttpError(
      400,
      `Tag name must be at most ${TAG_NAME_MAX} characters`,
      "TAG_NAME_TOO_LONG"
    );
  }
  if (/[\u0000-\u001f\u007f]/.test(name)) {
    throw new HttpError(400, "Invalid tag name", "TAG_NAME_INVALID");
  }
  let color = null;
  if (body.color !== undefined && body.color !== null && body.color !== "") {
    const raw = String(body.color).trim();
    if (!TAG_COLOR_PATTERN.test(raw)) {
      throw new HttpError(400, "Invalid tag color (expected #RRGGBB)", "TAG_COLOR_INVALID");
    }
    color = raw.toLowerCase();
  }
  return { name, color };
}

function formatTag(row) {
  return {
    id: row.id,
    name: row.name,
    color: row.color || null,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

route("GET", "/api/tags", async ({ res, user }) => {
  const { data, error } = await supabaseAdmin
    .from("tags")
    .select("id,name,color,created_at,updated_at")
    .eq("workspace_id", user.workspace_id)
    .order("name", { ascending: true });
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      console.warn("[tags] table manquante — retourne []");
      sendJson(res, 200, { success: true, tags: [] });
      return;
    }
    throw dbError("tags.list", error);
  }
  sendJson(res, 200, { success: true, tags: (data || []).map(formatTag) });
}, { auth: true });

route(["POST", "PUT"], "/api/tags", async ({ req, res, user }) => {
  await requireWorkspaceRole(user.workspace_id, user.id, ["Owner", "Admin", "Editor"]);
  enforce(limiterTags, `tags:${user.id}`);
  const body = await getJsonBody(req);
  const { name, color } = parseTagInput(body);
  const idInput = body.id ?? body.tag_id;
  const hasId = idInput !== undefined && idInput !== null && idInput !== "";
  let id = null;
  if (hasId) {
    id = String(idInput);
    if (!TAG_ID_PATTERN.test(id)) {
      throw new HttpError(400, "Invalid tag id", "TAG_ID_INVALID");
    }
  }
  if (!hasId) {
    const { count, error: countError } = await supabaseAdmin
      .from("tags")
      .select("id", { count: "exact", head: true })
      .eq("workspace_id", user.workspace_id);
    if (countError) {
      if (isSchemaCacheMissingError(countError)) {
        throw new HttpError(503, "Tags are not available yet", "TAGS_UNAVAILABLE");
      }
      throw dbError("tags.count", countError);
    }
    if (Number(count) >= MAX_TAGS_PER_USER) {
      throw new HttpError(
        400,
        `You can have at most ${MAX_TAGS_PER_USER} tags.`,
        "TAGS_LIMIT_REACHED"
      );
    }
  }
  const row = {
    user_id: user.id,
    workspace_id: user.workspace_id,
    name,
    color,
    updated_at: new Date().toISOString(),
  };
  const query = hasId
    ? supabaseAdmin
        .from("tags")
        .update(row)
        .eq("id", id)
        .eq("workspace_id", user.workspace_id)
        .select("id,name,color,created_at,updated_at")
        .maybeSingle()
    : supabaseAdmin
        .from("tags")
        .insert(row)
        .select("id,name,color,created_at,updated_at")
        .maybeSingle();
  const { data, error } = await query;
  if (error) {
    if (error.code === "23505" || /duplicate key/i.test(error.message || "")) {
      throw new HttpError(409, "A tag with this name already exists", "TAG_DUPLICATE");
    }
    if (isSchemaCacheMissingError(error)) {
      throw new HttpError(503, "Tags are not available yet", "TAGS_UNAVAILABLE");
    }
    throw dbError("tags.save", error);
  }
  if (!data) {
    if (hasId) throw new HttpError(404, "Tag not found", "TAG_NOT_FOUND");
    throw dbError("tags.save", new Error("No row returned"));
  }
  sendJson(res, 200, { success: true, tag: formatTag(data) });
}, { auth: true });

route("DELETE", "/api/tags", async ({ req, res, url, user }) => {
  await requireWorkspaceRole(user.workspace_id, user.id, ["Owner", "Admin", "Editor"]);
  enforce(limiterTags, `tags:${user.id}`);
  let id = url.searchParams.get("id");
  if (!id) {
    const body = await getJsonBody(req).catch(() => ({}));
    id = body.id ?? body.tag_id ?? null;
  }
  if (!id || !TAG_ID_PATTERN.test(String(id))) {
    throw new HttpError(400, "Invalid tag id", "TAG_ID_INVALID");
  }
  const { data, error } = await supabaseAdmin
    .from("tags")
    .delete()
    .eq("id", id)
    .eq("workspace_id", user.workspace_id)
    .select("id")
    .maybeSingle();
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      sendJson(res, 200, { success: true });
      return;
    }
    throw dbError("tags.delete", error);
  }
  if (!data) throw new HttpError(404, "Tag not found", "TAG_NOT_FOUND");
  sendJson(res, 200, { success: true });
}, { auth: true });

// ============================================================
// ROUTES — GROUPS (colonnes du board : To Do, In Progress, …)
// ============================================================
const GROUP_COLUMNS = "id,name,color,created_at,updated_at";

function parseGroupInput(body) {
  const name = String(body.name ?? "").trim();
  if (!name) {
    throw new HttpError(400, "Group name is required", "GROUP_NAME_REQUIRED");
  }
  if (name.length > GROUP_NAME_MAX) {
    throw new HttpError(
      400,
      `Group name must be at most ${GROUP_NAME_MAX} characters`,
      "GROUP_NAME_TOO_LONG"
    );
  }
  if (/[\u0000-\u001f\u007f]/.test(name)) {
    throw new HttpError(400, "Invalid group name", "GROUP_NAME_INVALID");
  }
  if (GROUP_RESERVED_NAMES.has(name.toLowerCase())) {
    throw new HttpError(400, "This group name is reserved", "GROUP_NAME_RESERVED");
  }
  let color = null;
  if (body.color !== undefined && body.color !== null && body.color !== "") {
    const raw = String(body.color).trim();
    if (!TAG_COLOR_PATTERN.test(raw)) {
      throw new HttpError(400, "Invalid group color (expected #RRGGBB)", "GROUP_COLOR_INVALID");
    }
    color = raw.toLowerCase();
  }
  return { name, color };
}

function formatGroup(row) {
  return {
    id: row.id,
    name: row.name,
    color: row.color || null,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

route("GET", "/api/groups", async ({ res, user }) => {
  const { data, error } = await supabaseAdmin
    .from("groups")
    .select(GROUP_COLUMNS)
    .eq("workspace_id", user.workspace_id)
    .order("created_at", { ascending: true });
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      console.warn("[groups] table manquante — retourne []");
      sendJson(res, 200, { success: true, groups: [] });
      return;
    }
    throw dbError("groups.list", error);
  }
  sendJson(res, 200, { success: true, groups: (data || []).map(formatGroup) });
}, { auth: true });

route(["POST", "PUT"], "/api/groups", async ({ req, res, user }) => {
  await requireWorkspaceRole(user.workspace_id, user.id, ["Owner", "Admin", "Editor"]);
  enforce(limiterGroups, `groups:${user.id}`);
  const body = await getJsonBody(req);
  const { name, color } = parseGroupInput(body);

  const idInput = body.id ?? body.group_id;
  const hasId = idInput !== undefined && idInput !== null && idInput !== "";
  let id = null;
  if (hasId) {
    id = String(idInput);
    if (!TAG_ID_PATTERN.test(id)) {
      throw new HttpError(400, "Invalid group id", "GROUP_ID_INVALID");
    }
  } else {
    const { count, error: countError } = await supabaseAdmin
      .from("groups")
      .select("id", { count: "exact", head: true })
      .eq("workspace_id", user.workspace_id);
    if (countError) {
      if (isSchemaCacheMissingError(countError)) {
        throw new HttpError(503, "Groups are not available yet", "GROUPS_UNAVAILABLE");
      }
      throw dbError("groups.count", countError);
    }
    if (Number(count) >= MAX_GROUPS_PER_USER) {
      throw new HttpError(
        400,
        `You can have at most ${MAX_GROUPS_PER_USER} groups.`,
        "GROUPS_LIMIT_REACHED"
      );
    }
  }

  const row = {
    user_id: user.id,
    workspace_id: user.workspace_id,
    name,
    color,
    updated_at: new Date().toISOString(),
  };

  const query = hasId
    ? supabaseAdmin
        .from("groups")
        .update(row)
        .eq("id", id)
        .eq("workspace_id", user.workspace_id)
        .select(GROUP_COLUMNS)
        .maybeSingle()
    : supabaseAdmin
        .from("groups")
        .insert(row)
        .select(GROUP_COLUMNS)
        .maybeSingle();

  const { data, error } = await query;
  if (error) {
    if (error.code === "23505" || /duplicate key/i.test(error.message || "")) {
      throw new HttpError(409, "A group with this name already exists", "GROUP_DUPLICATE");
    }
    if (isSchemaCacheMissingError(error)) {
      throw new HttpError(503, "Groups are not available yet", "GROUPS_UNAVAILABLE");
    }
    throw dbError("groups.save", error);
  }
  if (!data) {
    if (hasId) throw new HttpError(404, "Group not found", "GROUP_NOT_FOUND");
    throw dbError("groups.save", new Error("No row returned"));
  }
  sendJson(res, 200, { success: true, group: formatGroup(data) });
}, { auth: true });

route("DELETE", "/api/groups", async ({ req, res, url, user }) => {
  await requireWorkspaceRole(user.workspace_id, user.id, ["Owner", "Admin", "Editor"]);
  enforce(limiterGroups, `groups:${user.id}`);
  let id = url.searchParams.get("id");
  if (!id) {
    const body = await getJsonBody(req).catch(() => ({}));
    id = body.id ?? body.group_id ?? null;
  }
  if (!id || !TAG_ID_PATTERN.test(String(id))) {
    throw new HttpError(400, "Invalid group id", "GROUP_ID_INVALID");
  }
  const { data, error } = await supabaseAdmin
    .from("groups")
    .delete()
    .eq("id", id)
    .eq("workspace_id", user.workspace_id)
    .select("id")
    .maybeSingle();
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      sendJson(res, 200, { success: true });
      return;
    }
    throw dbError("groups.delete", error);
  }
  if (!data) throw new HttpError(404, "Group not found", "GROUP_NOT_FOUND");
  sendJson(res, 200, { success: true });
}, { auth: true });

// ============================================================
// BLOC 3 — ROUTES — SAVED REPLIES
// ============================================================
const SAVED_REPLY_COLUMNS = "id,name,content,created_at,updated_at";

function parseSavedReplyInput(body) {
  const name = String(body.name ?? body.title ?? body.label ?? "").trim();
  const content = String(body.content ?? body.text ?? body.body ?? "").trim();
  if (!name) {
    throw new HttpError(400, "Saved reply name is required", "SAVED_REPLY_NAME_REQUIRED");
  }
  if (name.length > SAVED_REPLY_NAME_MAX) {
    throw new HttpError(
      400,
      `Saved reply name must be at most ${SAVED_REPLY_NAME_MAX} characters`,
      "SAVED_REPLY_NAME_TOO_LONG"
    );
  }
  if (/[\u0000-\u001f\u007f]/.test(name)) {
    throw new HttpError(400, "Invalid saved reply name", "SAVED_REPLY_NAME_INVALID");
  }
  if (!content) {
    throw new HttpError(400, "Saved reply content is required", "SAVED_REPLY_CONTENT_REQUIRED");
  }
  if (content.length > SAVED_REPLY_CONTENT_MAX) {
    throw new HttpError(
      400,
      `Saved reply content must be at most ${SAVED_REPLY_CONTENT_MAX} characters`,
      "SAVED_REPLY_CONTENT_TOO_LONG"
    );
  }
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(content)) {
    throw new HttpError(400, "Invalid saved reply content", "SAVED_REPLY_CONTENT_INVALID");
  }
  return { name, content };
}

function formatSavedReply(row) {
  return {
    id: row.id,
    name: row.name,
    content: row.content,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

route("GET", "/api/saved-replies", async ({ res, user }) => {
  const { data, error } = await supabaseAdmin
    .from("saved_replies")
    .select(SAVED_REPLY_COLUMNS)
    .eq("workspace_id", user.workspace_id)
    .order("created_at", { ascending: true });
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      console.warn("[saved_replies] table manquante — retourne []");
      sendJson(res, 200, { success: true, replies: [] });
      return;
    }
    throw dbError("saved_replies.list", error);
  }
  sendJson(res, 200, { success: true, replies: (data || []).map(formatSavedReply) });
}, { auth: true });

route(["POST", "PUT"], "/api/saved-replies", async ({ req, res, user }) => {
  await requireWorkspaceRole(user.workspace_id, user.id, ["Owner", "Admin", "Editor"]);
  enforce(limiterSavedReplies, `saved-replies:${user.id}`);
  const body = await getJsonBody(req);
  const { name, content } = parseSavedReplyInput(body);
  const idInput = body.id ?? body.reply_id;
  const hasId = idInput !== undefined && idInput !== null && idInput !== "";
  let id = null;
  if (hasId) {
    id = String(idInput);
    if (!SAVED_REPLY_ID_PATTERN.test(id)) {
      throw new HttpError(400, "Invalid saved reply id", "SAVED_REPLY_ID_INVALID");
    }
  } else {
    const { count, error: countError } = await supabaseAdmin
      .from("saved_replies")
      .select("id", { count: "exact", head: true })
      .eq("workspace_id", user.workspace_id);
    if (countError) {
      if (isSchemaCacheMissingError(countError)) {
        throw new HttpError(503, "Saved replies are not available yet", "SAVED_REPLIES_UNAVAILABLE");
      }
      throw dbError("saved_replies.count", countError);
    }
    if (Number(count) >= MAX_SAVED_REPLIES_PER_USER) {
      throw new HttpError(
        400,
        `You can have at most ${MAX_SAVED_REPLIES_PER_USER} saved replies.`,
        "SAVED_REPLIES_LIMIT_REACHED"
      );
    }
  }
  const row = {
    user_id: user.id,
    workspace_id: user.workspace_id,
    name,
    content,
    updated_at: new Date().toISOString(),
  };
  const query = hasId
    ? supabaseAdmin
        .from("saved_replies")
        .update(row)
        .eq("id", id)
        .eq("workspace_id", user.workspace_id)
        .select(SAVED_REPLY_COLUMNS)
        .maybeSingle()
    : supabaseAdmin
        .from("saved_replies")
        .insert(row)
        .select(SAVED_REPLY_COLUMNS)
        .maybeSingle();
  const { data, error } = await query;
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      throw new HttpError(503, "Saved replies are not available yet", "SAVED_REPLIES_UNAVAILABLE");
    }
    throw dbError("saved_replies.save", error);
  }
  if (!data) {
    if (hasId) throw new HttpError(404, "Saved reply not found", "SAVED_REPLY_NOT_FOUND");
    throw dbError("saved_replies.save", new Error("No row returned"));
  }
  sendJson(res, 200, { success: true, reply: formatSavedReply(data) });
}, { auth: true });

route("DELETE", "/api/saved-replies", async ({ req, res, url, user }) => {
  await requireWorkspaceRole(user.workspace_id, user.id, ["Owner", "Admin", "Editor"]);
  enforce(limiterSavedReplies, `saved-replies:${user.id}`);
  let id = url.searchParams.get("id");
  if (!id) {
    const body = await getJsonBody(req).catch(() => ({}));
    id = body.id ?? body.reply_id ?? null;
  }
  if (!id || !SAVED_REPLY_ID_PATTERN.test(String(id))) {
    throw new HttpError(400, "Invalid saved reply id", "SAVED_REPLY_ID_INVALID");
  }
  const { data, error } = await supabaseAdmin
    .from("saved_replies")
    .delete()
    .eq("id", id)
    .eq("workspace_id", user.workspace_id)
    .select("id")
    .maybeSingle();
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      sendJson(res, 200, { success: true });
      return;
    }
    throw dbError("saved_replies.delete", error);
  }
  if (!data) throw new HttpError(404, "Saved reply not found", "SAVED_REPLY_NOT_FOUND");
  sendJson(res, 200, { success: true });
}, { auth: true });

// ============================================================
// ROUTES — WORKSPACE IDEAS (CREATE)
// ============================================================
function parseWorkspaceIdea(body) {
  const title = String(body.title || "").trim();
  const description = String(body.description || "").slice(0, 10000);
  const imageUrl = body.imageUrl == null ? null : String(body.imageUrl);
  const groupId = String(body.groupId || "unassigned").slice(0, 80);
  const tagIds = Array.isArray(body.tagIds)
    ? [...new Set(body.tagIds.map((value) => String(value)).filter((value) => value.length <= 80))].slice(0, 100)
    : [];
  if (!title || title.length > 500) throw new HttpError(400, "Idea title must contain between 1 and 500 characters.", "IDEA_TITLE_INVALID");
  if (imageUrl && imageUrl.length > 750000) throw new HttpError(413, "Idea image is too large. Choose a smaller image.", "IDEA_IMAGE_TOO_LARGE");
  return { title, description, image_url: imageUrl, group_id: groupId, tag_ids: tagIds };
}

async function validateWorkspaceIdeaRelations(idea, workspaceId) {
  if (idea.group_id !== "unassigned") {
    const { data: group, error } = await supabaseAdmin
      .from("groups")
      .select("id")
      .eq("id", idea.group_id)
      .eq("workspace_id", workspaceId)
      .maybeSingle();
    if (error) throw dbError("workspace_ideas.group validation", error);
    if (!group) throw new HttpError(400, "The selected group does not belong to this workspace.", "IDEA_GROUP_INVALID");
  }
  if (idea.tag_ids.length) {
    if (idea.tag_ids.some((id) => !TAG_ID_PATTERN.test(id))) {
      throw new HttpError(400, "One or more idea tags are invalid.", "IDEA_TAG_INVALID");
    }
    const { data: tags, error } = await supabaseAdmin
      .from("tags")
      .select("id")
      .eq("workspace_id", workspaceId)
      .in("id", idea.tag_ids);
    if (error) throw dbError("workspace_ideas.tag validation", error);
    if ((tags || []).length !== idea.tag_ids.length) {
      throw new HttpError(400, "One or more selected tags do not belong to this workspace.", "IDEA_TAG_INVALID");
    }
  }
}

function formatWorkspaceIdea(row) {
  return {
    id: row.id,
    title: row.title,
    description: row.description || "",
    imageUrl: row.image_url || undefined,
    groupId: row.group_id || "unassigned",
    tagIds: Array.isArray(row.tag_ids) ? row.tag_ids : [],
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

route("GET", "/api/ideas", async ({ res, user }) => {
  const { data, error } = await supabaseAdmin
    .from("workspace_ideas")
    .select("*")
    .eq("workspace_id", user.workspace_id)
    .order("created_at", { ascending: false });
  if (error) throw dbError("workspace_ideas.list", error);
  sendJson(res, 200, { success: true, ideas: (data || []).map(formatWorkspaceIdea) }, { "Cache-Control": "no-store, private" });
}, { auth: true });

route("POST", "/api/ideas", async ({ req, res, user }) => {
  await requireWorkspaceRole(user.workspace_id, user.id, ["Owner", "Admin", "Editor"]);
  const body = await getJsonBody(req);
  const idea = parseWorkspaceIdea(body);
  await validateWorkspaceIdeaRelations(idea, user.workspace_id);
  const row = { ...idea, workspace_id: user.workspace_id, created_by: user.id };
  const requestedId = String(body.id || "");
  if (requestedId) {
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(requestedId)) {
      throw new HttpError(400, "Invalid idea id.", "IDEA_ID_INVALID");
    }
    row.id = requestedId;
  }
  const { data, error } = await supabaseAdmin
    .from("workspace_ideas")
    .insert(row)
    .select("*")
    .single();
  if (error) throw dbError("workspace_ideas.create", error);
  sendJson(res, 201, { success: true, idea: formatWorkspaceIdea(data) });
}, { auth: true });

route("PUT", "/api/ideas", async ({ req, res, user }) => {
  await requireWorkspaceRole(user.workspace_id, user.id, ["Owner", "Admin", "Editor"]);
  const body = await getJsonBody(req);
  const id = String(body.id || "");
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id)) {
    throw new HttpError(400, "Invalid idea id.", "IDEA_ID_INVALID");
  }
  const idea = parseWorkspaceIdea(body);
  await validateWorkspaceIdeaRelations(idea, user.workspace_id);
  const { data, error } = await supabaseAdmin
    .from("workspace_ideas")
    .update({ ...idea, updated_at: new Date().toISOString() })
    .eq("id", id)
    .eq("workspace_id", user.workspace_id)
    .select("*")
    .maybeSingle();
  if (error) throw dbError("workspace_ideas.update", error);
  if (!data) throw new HttpError(404, "Idea not found in this workspace.", "IDEA_NOT_FOUND");
  sendJson(res, 200, { success: true, idea: formatWorkspaceIdea(data) });
}, { auth: true });

route("DELETE", "/api/ideas", async ({ url, res, user }) => {
  await requireWorkspaceRole(user.workspace_id, user.id, ["Owner", "Admin", "Editor"]);
  const id = String(url.searchParams.get("id") || "");
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id)) {
    throw new HttpError(400, "Invalid idea id.", "IDEA_ID_INVALID");
  }
  const { data, error } = await supabaseAdmin
    .from("workspace_ideas")
    .delete()
    .eq("id", id)
    .eq("workspace_id", user.workspace_id)
    .select("id")
    .maybeSingle();
  if (error) throw dbError("workspace_ideas.delete", error);
  if (!data) throw new HttpError(404, "Idea not found in this workspace.", "IDEA_NOT_FOUND");
  sendJson(res, 200, { success: true });
}, { auth: true });

// ============================================================
// ROUTES — SCHEDULED POSTS
// ============================================================
function sanitizePostExtension(fileName) {
  const raw = String(fileName || "").split(".").pop() || "";
  const ext = raw.toLowerCase();
  return /^[a-z0-9]{1,10}$/.test(ext) ? ext : "bin";
}

const POST_MEDIA_EXTENSIONS = new Set([
  "jpg", "jpeg", "png", "gif", "webp", "avif", "heic", "heif", "bmp", "tif", "tiff",
  "mp4", "m4v", "mov", "webm", "mkv", "avi", "3gp",
]);

// Le bucket de médias est public : on n'y accepte que de vraies images / vidéos,
// jamais de HTML, de SVG ou de script qui s'exécuterait depuis notre domaine de stockage.
function validatePostMedia(file) {
  const mimeType = String(file.mimeType || "").toLowerCase();
  if (!/^(image|video)\/[a-z0-9][a-z0-9.+-]*$/.test(mimeType) || mimeType === "image/svg+xml") {
    throw new HttpError(400, "Unsupported media type. Use images or videos.", "UNSUPPORTED_MEDIA_TYPE");
  }
  const head = file.buffer.subarray(0, 512).toString("latin1").trimStart().toLowerCase();
  if (head.startsWith("<") || head.startsWith("<?xml") || head.startsWith("<svg")) {
    throw new HttpError(400, "Unsupported media type. Use images or videos.", "UNSUPPORTED_MEDIA_TYPE");
  }
  const rawExt = sanitizePostExtension(file.fileName);
  const ext = POST_MEDIA_EXTENSIONS.has(rawExt)
    ? rawExt
    : mimeType.startsWith("video/") ? "mp4" : "jpg";
  return { mimeType, ext };
}

async function uploadPostFile(userId, file) {
  const { mimeType, ext } = validatePostMedia(file);
  const objectPath = `${userId}/${crypto.randomUUID()}.${ext}`;
  const { error } = await supabaseAdmin.storage
    .from(POST_MEDIA_BUCKET)
    .upload(objectPath, file.buffer, { contentType: mimeType });
  if (error) throw error;
  const { data: pub } = supabaseAdmin.storage.from(POST_MEDIA_BUCKET).getPublicUrl(objectPath);
  return {
    url: pub.publicUrl,
    path: objectPath,
    kind: mimeType.startsWith("video/") ? "video" : "image",
  };
}

route("POST", "/api/posts", async (ctx) => {
  const { req, user } = ctx;
  enforce(limiterPosts, `posts:${user.id}`);
  const declared = Number(req.headers["content-length"] || 0);
  if (declared > MAX_POST_UPLOAD_TOTAL + 2 * 1024 * 1024) {
    throw tooLargeError("Post media is too large.");
  }
  // Les uploads lourds (ou de taille inconnue) partagent les créneaux vidéo :
  // sans cela, quelques requêtes simultanées suffisent à saturer la mémoire.
  const heavy = !declared || declared > 1024 * 1024;
  if (!heavy) return createPost(ctx, declared);
  await acquireVideoSlot();
  try {
    await createPost(ctx, declared);
  } finally {
    releaseVideoSlot();
  }
}, { auth: true });

async function createPost({ req, res, user }) {
  let upload;
  try {
    upload = await parseMultipartAny(req, {
      maxFiles: MAX_POST_FILES,
      maxFileSize: MAX_POST_FILE_SIZE,
      maxTotalBytes: MAX_POST_UPLOAD_TOTAL + 2 * 1024 * 1024,
    });
  } catch (error) {
    if (error?.code === "FILE_TOO_LARGE") {
      throw new HttpError(
        400,
        `Each file must be under ${MAX_POST_FILE_SIZE / 1024 / 1024} MB.`,
        "FILE_TOO_LARGE"
      );
    }
    if (error?.code === "TOO_MANY_FILES") {
      throw new HttpError(
        400,
        `Posts are limited to ${MAX_POST_FILES} files.`,
        "TOO_MANY_FILES"
      );
    }
    throw error instanceof HttpError ? error : new HttpError(400, "Could not read the uploaded files.");
  }
  let data;
  try {
    data = JSON.parse(upload.fields.data || "{}");
  } catch {
    throw new HttpError(400, "Invalid data JSON", "INVALID_DATA_JSON");
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw new HttpError(400, "Invalid data payload", "INVALID_DATA_PAYLOAD");
  }
  const userId = user.id;
  const files = upload.files;
  for (const f of files) {
    if (f.fieldname === "media" || f.fieldname.startsWith("media_")) validatePostMedia(f);
  }
  const workspaceId = await resolveWorkspaceIdForUser(user.id, req.headers["x-stone-workspace-id"]);
  user.workspace_id = workspaceId;
  const requestContext = workspaceRequestContext.getStore();
  if (requestContext) {
    requestContext.userId = user.id;
    requestContext.workspaceId = workspaceId;
  }
  const actorMembership = await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin", "Editor"]);
  const { data: workspaceSettings, error: workspaceSettingsError } = await supabaseAdmin
    .from("workspaces")
    .select("require_post_approval")
    .eq("id", workspaceId)
    .single();
  if (workspaceSettingsError) throw dbError("workspaces.post approval setting", workspaceSettingsError);
  const approvalStatus = workspaceSettings?.require_post_approval
    && actorMembership.role === "Editor"
    && data.scheduleMode !== "save_in_folder"
      ? "pending"
      : "not_required";
  const external = Array.isArray(data.externalNetworks) ? data.externalNetworks : [];
  const networks = [...new Set([
    ...(Array.isArray(data.networks) ? data.networks : []),
    ...external,
  ])];
  if (networks.length === 0) {
    throw new HttpError(400, "At least one network is required", "NO_NETWORK");
  }
  if (data.scheduleMode !== "save_in_folder") {
    for (const provider of SOCIAL_MANAGED_PROVIDERS) {
      if (!networks.includes(provider)) continue;
      const account = await getSocialAccount(provider, userId, { refresh: false, workspaceId: user.workspace_id });
      if (!account?.access_token) {
        throw new HttpError(409, SOCIAL_PROVIDER_LABELS[provider] + " is not connected. Connect it from Settings > Channels first.", "SOCIAL_ACCOUNT_NOT_CONNECTED");
      }
      const expiresAt = account.access_expires_at ? new Date(account.access_expires_at).getTime() : Infinity;
      if (expiresAt <= Date.now() + 30000) {
        throw new HttpError(409, SOCIAL_PROVIDER_LABELS[provider] + " needs to be reconnected before publishing.", "SOCIAL_TOKEN_EXPIRED");
      }
      const ownMedia = files.filter((f) => f.fieldname === "media_" + provider);
      const providerMedia = ownMedia.length ? ownMedia : files.filter((f) => f.fieldname === "media");
      if (providerMedia.length) {
        throw new HttpError(400, SOCIAL_PROVIDER_LABELS[provider] + " currently supports text-only publishing in Stone. Remove its attached media or select a media-supported channel.", "SOCIAL_TEXT_ONLY");
      }
    }
  }

  if (networks.includes("threads") && data.scheduleMode !== "save_in_folder") {
    // On refuse dès maintenant ce que Threads refuserait au moment de publier,
    // avant d'enregistrer le post ou d'envoyer les fichiers.
    const own = files.filter((f) => f.fieldname === "media_threads");
    const threadsFiles = own.length ? own : files.filter((f) => f.fieldname === "media");
    const threadsText = String((data.contents && typeof data.contents === "object" ? data.contents.threads : undefined) ?? data.content ?? "");
    validateThreadsPostInput(threadsText, threadsFiles.map((f) => ({
      mimeType: String(f.mimeType || "").toLowerCase(), size: f.buffer?.length || 0,
    })));
    const threadsAccount = await getThreadsAccount(userId, { refresh: false }).catch(() => null);
    if (!threadsAccount?.account_id) {
      throw new HttpError(409, "Threads is not connected. Connect it from the Channels page, then try again.", "THREADS_NOT_CONNECTED");
    }
  }
  const shared = await Promise.all(
    files.filter((f) => f.fieldname === "media").map((f) => uploadPostFile(userId, f))
  );
  const contents = data.contents && typeof data.contents === "object" ? data.contents : {};
  const channelKeys = data.channelKeys && typeof data.channelKeys === "object" ? data.channelKeys : {};
  let scheduledAt = null;
  if (data.scheduleMode === "later") {
    const parsed = new Date(data.scheduledAt);
    if (Number.isNaN(parsed.getTime())) {
      throw new HttpError(400, "Invalid scheduledAt", "INVALID_SCHEDULED_AT");
    }
    scheduledAt = parsed.toISOString();
  } else if (data.scheduleMode === "now") {
    scheduledAt = new Date().toISOString();
  }
  const rows = [];
  for (const network of networks) {
    const own = files.filter((f) => f.fieldname === `media_${network}`);
    const media = own.length
      ? await Promise.all(own.map((f) => uploadPostFile(userId, f)))
      : shared;
    rows.push({
      user_id: userId,
      created_by: userId,
      assigned_to: null,
      approval_status: approvalStatus,
      approval_requested_at: approvalStatus === "pending" ? new Date().toISOString() : null,
      workspace_id: user.workspace_id || await personalWorkspaceId(userId),
      network,
      channel_key: channelKeys[network] ?? null,
      title: String(data.title || "").slice(0, 500),
      content: String(contents[network] ?? ""),
      scheduled_at: scheduledAt,
      status:
        data.scheduleMode === "save_in_folder"
          ? "draft"
          : external.includes(network)
          ? "external"
          : "scheduled",
      media,
      tag_ids: Array.isArray(data.tagIds) ? data.tagIds : [],
      options: network === "youtube" ? data.youtube ?? null : null,
    });
  }
  const { data: inserted, error } = await supabaseAdmin
    .from("scheduled_posts")
    .insert(rows)
    .select();
  if (error) throw dbError("scheduled_posts.insert", error);
  for (const post of inserted || []) {
    await writeWorkspaceActivity(workspaceId, userId, "post_created", "post", post.id, {
      network: post.network,
      title: post.title || "",
      approval_status: post.approval_status || "not_required",
    });
  }
  if (approvalStatus === "pending") {
    const { data: approvers, error: approverError } = await supabaseAdmin
      .from("workspace_members")
      .select("user_id")
      .eq("workspace_id", workspaceId)
      .in("role", ["Owner", "Admin"]);
    if (approverError) throw dbError("workspace_members.approvers", approverError);
    const recipients = (approvers || []).map((member) => member.user_id);
    for (const post of inserted || []) {
      await writeWorkspaceNotifications({
        workspaceId,
        actorId: userId,
        type: "post_approval_requested",
        entityType: "post",
        entityId: post.id,
        message: "A post is waiting for your approval.",
        recipientIds: recipients,
      });
    }
  }
  if (data.scheduleMode === "now") {
    for (const post of (inserted || []).filter((item) => item.network === "threads" && item.status === "external" && item.approval_status !== "pending")) {
      // Une vidéo peut demander jusqu'à 2 minutes de traitement chez Threads :
      // on publie en arrière-plan pour ne pas dépasser le délai de la requête
      // (la tâche périodique reprend le post s'il n'a pas pu partir).
      if ((post.media || []).some((item) => item?.kind === "video")) {
        void publishThreadsScheduledPost(post).catch((error) =>
          console.warn("[threads] background publication failed:", post.id, error?.message || error));
        continue;
      }
      const externalId = await publishThreadsScheduledPost(post);
      if (externalId) {
        post.status = "published";
        post.external_id = externalId;
        post.published_at = new Date().toISOString();
      }
    }
    for (const post of (inserted || []).filter((item) => SOCIAL_MANAGED_PROVIDERS.includes(item.network) && item.status === "external" && item.approval_status !== "pending")) {
      const externalId = await publishSocialScheduledPost(post);
      if (externalId) {
        post.status = "published";
        post.external_id = externalId;
        post.published_at = new Date().toISOString();
      }
    }
  }
  sendJson(res, 200, { success: true, posts: inserted });
}

route("GET", "/api/posts/collaboration", async ({ res, url, user }) => {
  const workspaceId = user.workspace_id || await personalWorkspaceId(user.id);
  await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin", "Editor", "Viewer"]);
  const postId = String(url.searchParams.get("post_id") || "").trim();
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(postId)) {
    throw new HttpError(400, "A valid post id is required.", "POST_ID_REQUIRED");
  }
  const { data: post, error: postError } = await supabaseAdmin
    .from("scheduled_posts")
    .select("id,user_id,created_by,assigned_to,approval_status,approval_requested_at,approved_by,approved_at,network,title,content,scheduled_at,status")
    .eq("id", postId)
    .eq("workspace_id", workspaceId)
    .maybeSingle();
  if (postError) throw dbError("scheduled_posts.collaboration", postError);
  if (!post) throw new HttpError(404, "Post not found in this workspace.", "POST_NOT_FOUND");

  const [commentsResult, activityResult] = await Promise.all([
    supabaseAdmin.from("workspace_post_comments")
      .select("id,post_id,author_id,content,created_at,updated_at")
      .eq("workspace_id", workspaceId)
      .eq("post_id", postId)
      .order("created_at", { ascending: true })
      .limit(100),
    supabaseAdmin.from("workspace_activity")
      .select("id,actor_id,action,metadata,created_at")
      .eq("workspace_id", workspaceId)
      .eq("entity_type", "post")
      .eq("entity_id", postId)
      .order("created_at", { ascending: false })
      .limit(30),
  ]);
  if (commentsResult.error) throw dbError("workspace_post_comments.list", commentsResult.error);
  if (activityResult.error) throw dbError("workspace_activity.post list", activityResult.error);

  const profileIds = [
    post.user_id, post.created_by, post.assigned_to, post.approved_by,
    ...(commentsResult.data || []).map((item) => item.author_id),
    ...(activityResult.data || []).map((item) => item.actor_id),
  ];
  const profiles = await getWorkspaceProfileMap(profileIds);
  const profile = (id) => profiles.get(id) || { name: "Stone member", avatar_url: null };

  sendJson(res, 200, {
    success: true,
    post: {
      ...post,
      created_by: post.created_by || post.user_id,
      approval_status: post.approval_status || "not_required",
    },
    comments: (commentsResult.data || []).map((item) => ({
      ...item,
      author_name: profile(item.author_id).name,
      author_avatar_url: profile(item.author_id).avatar_url,
    })),
    activity: (activityResult.data || []).map((item) => ({
      ...item,
      actor_name: profile(item.actor_id).name,
      actor_avatar_url: profile(item.actor_id).avatar_url,
    })),
  }, { "Cache-Control": "no-store, private" });
}, { auth: true });

route("PATCH", "/api/posts/collaboration", async ({ req, res, user }) => {
  const workspaceId = user.workspace_id || await personalWorkspaceId(user.id);
  const body = await getJsonBody(req);
  const postId = String(body.post_id || "").trim();
  const action = String(body.action || "").trim();
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(postId)) {
    throw new HttpError(400, "A valid post id is required.", "POST_ID_REQUIRED");
  }
  const actor = await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin", "Editor", "Viewer"]);
  const { data: post, error: postError } = await supabaseAdmin
    .from("scheduled_posts")
    .select("id,user_id,created_by,assigned_to,approval_status,title,network")
    .eq("id", postId)
    .eq("workspace_id", workspaceId)
    .maybeSingle();
  if (postError) throw dbError("scheduled_posts.collaboration lookup", postError);
  if (!post) throw new HttpError(404, "Post not found in this workspace.", "POST_NOT_FOUND");

  let patch = {};
  let activityAction = "";
  let notificationType = "";
  let notificationMessage = "";
  let recipients = [];

  if (action === "assign") {
    if (!["Owner", "Admin", "Editor"].includes(actor.role)) {
      throw new HttpError(403, "Your role cannot assign posts.", "WORKSPACE_ROLE_FORBIDDEN");
    }
    const assignedTo = body.assigned_to ? String(body.assigned_to) : null;
    if (assignedTo) {
      const targetMembership = await workspaceMembership(workspaceId, assignedTo);
      if (!targetMembership) throw new HttpError(400, "The assignee must be a member of this workspace.", "POST_ASSIGNEE_INVALID");
    }
    patch = { assigned_to: assignedTo };
    activityAction = "post_assigned";
    notificationType = "post_assigned";
    notificationMessage = "A post has been assigned to you.";
    recipients = assignedTo ? [assignedTo] : [];
  } else if (action === "request_approval") {
    if (!["Owner", "Admin", "Editor"].includes(actor.role)) {
      throw new HttpError(403, "Your role cannot request approval.", "WORKSPACE_ROLE_FORBIDDEN");
    }
    patch = {
      approval_status: "pending",
      approval_requested_at: new Date().toISOString(),
      approved_by: null,
      approved_at: null,
    };
    activityAction = "post_approval_requested";
    notificationType = "post_approval_requested";
    notificationMessage = "A post is waiting for your approval.";
    const { data: approvers, error: approverError } = await supabaseAdmin
      .from("workspace_members").select("user_id").eq("workspace_id", workspaceId).in("role", ["Owner", "Admin"]);
    if (approverError) throw dbError("workspace_members.approvers", approverError);
    recipients = (approvers || []).map((member) => member.user_id);
  } else if (action === "approve" || action === "request_changes") {
    if (!["Owner", "Admin"].includes(actor.role)) {
      throw new HttpError(403, "Only an Owner or Admin can review posts.", "WORKSPACE_APPROVAL_FORBIDDEN");
    }
    if (action === "approve") {
      patch = { approval_status: "approved", approved_by: user.id, approved_at: new Date().toISOString() };
      activityAction = "post_approved";
      notificationType = "post_approved";
      notificationMessage = "Your post has been approved.";
    } else {
      patch = { approval_status: "changes_requested", approved_by: null, approved_at: null };
      activityAction = "post_changes_requested";
      notificationType = "post_changes_requested";
      notificationMessage = "Changes have been requested on your post.";
    }
    recipients = [post.created_by || post.user_id, post.assigned_to].filter(Boolean);
  } else {
    throw new HttpError(400, "Unsupported collaboration action.", "POST_COLLABORATION_ACTION_INVALID");
  }

  const { data: updated, error: updateError } = await supabaseAdmin
    .from("scheduled_posts")
    .update(patch)
    .eq("id", postId)
    .eq("workspace_id", workspaceId)
    .select("id,user_id,created_by,assigned_to,approval_status,approval_requested_at,approved_by,approved_at")
    .single();
  if (updateError) throw dbError("scheduled_posts.collaboration update", updateError);

  await writeWorkspaceActivity(workspaceId, user.id, activityAction, "post", postId, {
    ...patch,
    title: post.title || "",
    network: post.network,
  });
  await writeWorkspaceNotifications({
    workspaceId,
    actorId: user.id,
    type: notificationType,
    entityType: "post",
    entityId: postId,
    message: notificationMessage,
    recipientIds: recipients,
  });
  sendJson(res, 200, { success: true, post: updated });
}, { auth: true });

route("POST", "/api/posts/comments", async ({ req, res, user }) => {
  const workspaceId = user.workspace_id || await personalWorkspaceId(user.id);
  await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin", "Editor", "Viewer"]);
  const body = await getJsonBody(req);
// ============================================================
// STONE — API SERVER
// ============================================================
//
// Variables d'environnement
//   Obligatoires : SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY
//   Production   : NODE_ENV=production, APP_URL, OAUTH_REDIRECT_URL,
//                  OAUTH_STATE_SECRET (32+ caractères aléatoires)
//   Obligatoire en production : TOKEN_ENCRYPTION_KEY (32+ caractères aléatoires) →
//                  chiffre les tokens OAuth avant leur stockage.
//                  Dropbox / Google Drive / Google Photos / Instagram en base
//                  (AES-256-GCM). Les anciens tokens en clair restent lisibles.
//   Mot de passe oublié :
//                  PASSWORD_RESET_REDIRECT_URL (optionnel, défaut :
//                  ${APP_URL}/#/reset-password).
//   Photos TikTok: URL publique de CE serveur :
//                  PUBLIC_API_URL → VITE_API_BASE_URL → RAILWAY_PUBLIC_DOMAIN
//                  → RENDER_EXTERNAL_URL
//   TikTok       : TIKTOK_AUDITED=1 une fois l'app auditée par TikTok.
//   Pinterest    : PINTEREST_APP_ID, PINTEREST_APP_SECRET.
//   YouTube      : YOUTUBE_CLIENT_ID, YOUTUBE_CLIENT_SECRET.
//   Google Drive : GOOGLE_DRIVE_CLIENT_ID, GOOGLE_DRIVE_CLIENT_SECRET
//                  (fallback sur les identifiants YouTube si absents).
//   Google Photos: GOOGLE_PHOTOS_CLIENT_ID, GOOGLE_PHOTOS_CLIENT_SECRET
//                  (fallback sur Google Drive / YouTube si absents).
//                  GOOGLE_PHOTOS_REDIRECT_URI
//                  (défaut : ${APP_URL}/googlephotos/callback).
//   Canva        : CANVA_CLIENT_ID, CANVA_CLIENT_SECRET.
//   Dropbox      : DROPBOX_APP_KEY, DROPBOX_APP_SECRET.
//   Threads      : THREADS_APP_ID, THREADS_APP_SECRET, THREADS_REDIRECT_URI, THREADS_SCOPES.
//   Instagram    : META_APP_ID, META_APP_SECRET, META_IG_CONFIG_ID
//                  INSTAGRAM_REDIRECT_URI (défaut : ${PUBLIC_API_URL}/api/instagram/callback)
//   Stripe       : STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET, STRIPE_PRICE_*
//   MFA (2FA)    : TOUT passe par le backend :
//                    - RECOVERY_CODE_PEPPER (32+ caractères aléatoires)
//                    - MFA_VERIFIED_SESSION_TTL_MINUTES (défaut : 15)
//                    - WEBAUTHN_RP_ID, WEBAUTHN_RP_NAME, WEBAUTHN_ORIGIN
//                      (défauts : stone-prod.vercel.app / Stone /
//                      https://stone-prod.vercel.app)
//                    - le frontend n'embarque PAS @supabase/supabase-js
//                    - le backend proxifie /auth/v1/factors* de Supabase Auth
//                    - ⚠️ Supabase Auth n'expose PAS `GET /auth/v1/factors` :
//                      la liste des facteurs est lue dans `user.factors`
//                    - après un verify, Supabase renvoie une session AAL2
//                      que le backend transmet au frontend pour qu'il la
//                      stocke (remplace la session AAL1)
//                    - les opérations sensibles exigent AAL2 via requireAal2()
//                    - un code de secours valide vérifie le session_id du JWT
//                      pendant la fenêtre configurée
//   Tags         : MAX_TAGS_PER_USER (défaut : 100)
//   Groups       : MAX_GROUPS_PER_USER (défaut : 50)
//   Saved replies: MAX_SAVED_REPLIES_PER_USER (défaut : 100)
// ============================================================
import { fileURLToPath } from "node:url";
import path from "node:path";
import { createServer } from "node:http";
import crypto from "node:crypto";
import { AsyncLocalStorage } from "node:async_hooks";
import fs from "node:fs";
import { createClient } from "@supabase/supabase-js";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import busboy from "busboy";
import Stripe from "stripe";

// ============================================================
// CHEMIN DU DOSSIER SERVER
// ============================================================
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const envPath = path.join(__dirname, ".env");

// ============================================================
// CHARGEMENT DU .env (robuste)
// ============================================================
function loadEnvFile(filePath) {
  if (!fs.existsSync(filePath)) return;
  try {
    const lines = fs.readFileSync(filePath, "utf-8").split(/\r?\n/);
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const idx = trimmed.indexOf("=");
      if (idx === -1) continue;
      const key = trimmed.slice(0, idx).trim();
      let value = trimmed.slice(idx + 1).trim();
      value = value.replace(/^(['"])(.*)\1$/, "$2");
      if (key && !(key in process.env)) {
        process.env[key] = value;
      }
    }
  } catch (error) {
    console.error(`Erreur lors du chargement de ${filePath}:`, error.message);
  }
}
loadEnvFile(envPath);

function env(name) {
  const value = process.env[name];
  return typeof value === "string" ? value.trim() : undefined;
}

const IS_PRODUCTION = env("NODE_ENV") === "production";

// Request-local workspace scope, including OAuth callbacks.
const workspaceRequestContext = new AsyncLocalStorage();


// ============================================================
// UTILITAIRES GÉNÉRIQUES
// ============================================================
class HttpError extends Error {
  constructor(status, message, code, headers, retryAfter) {
    super(message);
    this.name = "HttpError";
    this.status = status;
    this.code = code;
    this.headers = headers;
    this.retryAfter = retryAfter;
  }
}

const sha256 = (value) =>
  crypto.createHash("sha256").update(String(value)).digest("hex");
const normalizeEmail = (value) => String(value ?? "").trim().toLowerCase();
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const toBool = (v) => v === true || v === "true" || v === "1";
const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const inflight = new Map();
function withLock(key, fn) {
  const existing = inflight.get(key);
  if (existing) return existing;
  const promise = Promise.resolve()
    .then(fn)
    .finally(() => inflight.delete(key));
  inflight.set(key, promise);
  return promise;
}

const serialChains = new Map();
function runSerial(key, fn) {
  const previous = serialChains.get(key) || Promise.resolve();
  const result = previous.catch(() => {}).then(fn);
  const tail = result.catch(() => {});
  serialChains.set(key, tail);
  tail.then(() => {
    if (serialChains.get(key) === tail) serialChains.delete(key);
  });
  return result;
}

function createSeenCache(maxEntries, ttlMs) {
  const entries = new Map();
  return {
    has(key) {
      const expires = entries.get(key);
      if (!expires) return false;
      if (expires <= Date.now()) {
        entries.delete(key);
        return false;
      }
      return true;
    },
    add(key) {
      if (entries.size >= maxEntries) {
        entries.delete(entries.keys().next().value);
      }
      entries.set(key, Date.now() + ttlMs);
    },
  };
}

const callbackCache = new Map();
const CALLBACK_TTL_MS = 60_000;
function dedupeCallback(key, fn) {
  const cached = callbackCache.get(key);
  if (cached && cached.expires > Date.now()) return cached.promise;
  const promise = fn();
  callbackCache.set(key, { promise, expires: Date.now() + CALLBACK_TTL_MS });
  // On garde aussi les échecs en cache : un code OAuth ne sert qu'une fois,
  // donc rejouer le même callback (double chargement, retry d'un proxy…)
  // échouerait forcément avec « code déjà utilisé » et masquerait la vraie
  // erreur du premier passage.
  promise.catch(() => {});
  return promise;
}
setInterval(() => {
  const now = Date.now();
  for (const [key, entry] of callbackCache) {
    if (entry.expires <= now) callbackCache.delete(key);
  }
}, 60_000).unref?.();

async function fetchJson(resource, options = {}, timeoutMs = 15_000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(resource, {
      ...options,
      signal: controller.signal,
    });
    const data = await response.json().catch(() => ({}));
    return { response, data };
  } catch (error) {
    if (error?.name === "AbortError") {
      throw new HttpError(504, "Upstream service timed out", "UPSTREAM_TIMEOUT");
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

function upstreamError(name, error) {
  if (error instanceof HttpError) return error;
  console.error(`[upstream:${name}]`, error?.message || error);
  return new HttpError(502, `${name} is unreachable`, "UPSTREAM_UNREACHABLE");
}

function upstreamStatus(status) {
  if (status === 429) return 429;
  return status >= 500 ? 502 : 400;
}

const reconnectError = (name, code) =>
  new HttpError(409, `${name} session expired, please reconnect`, code);

function dbError(context, error) {
  console.error(`[db] ${context}:`, error?.message || error);
  return new HttpError(500, "Database error", "DB_ERROR");
}

// ============================================================
// DÉTECTION DES OBJETS POSTGRES ABSENTS (migration manquante)
// ============================================================
function isSchemaCacheMissingError(error) {
  const msg = String(error?.message || "");
  return (
    /could not find the (table|function)/i.test(msg) ||
    /in the schema cache/i.test(msg)
  );
}

// ============================================================
// CONFIGURATION
// ============================================================
const PORT = Number(env("PORT") || (IS_PRODUCTION ? 10000 : 3002));
const SUPABASE_URL = env("SUPABASE_URL");
const SUPABASE_ANON_KEY = env("SUPABASE_ANON_KEY");
const SUPABASE_SERVICE_ROLE_KEY = env("SUPABASE_SERVICE_ROLE_KEY");
const RECOVERY_CODE_PEPPER = env("RECOVERY_CODE_PEPPER");

const WEBAUTHN_RP_ID = env("WEBAUTHN_RP_ID") || "stone-prod.vercel.app";
const WEBAUTHN_RP_NAME = env("WEBAUTHN_RP_NAME") || "Stone";
const WEBAUTHN_ORIGIN = (
  env("WEBAUTHN_ORIGIN") || "https://stone-prod.vercel.app"
).replace(/\/+$/, "");

const MFA_VERIFIED_SESSION_TTL_MINUTES = Number(
  env("MFA_VERIFIED_SESSION_TTL_MINUTES") || 15
);
if (
  !Number.isSafeInteger(MFA_VERIFIED_SESSION_TTL_MINUTES) ||
  MFA_VERIFIED_SESSION_TTL_MINUTES < 1 ||
  MFA_VERIFIED_SESSION_TTL_MINUTES > 1440
) {
  throw new Error("MFA_VERIFIED_SESSION_TTL_MINUTES must be an integer between 1 and 1440");
}

// Fenêtre pendant laquelle une session vérifiée par passkey / code de secours
// reste autorisée à utiliser l'API (porte MFA globale). Elle est volontairement
// plus longue que le TTL « step-up » (opérations sensibles, 15 min par défaut).
const MFA_GATE_WINDOW_HOURS = Number(env("MFA_GATE_WINDOW_HOURS") || 720);
if (
  !Number.isSafeInteger(MFA_GATE_WINDOW_HOURS) ||
  MFA_GATE_WINDOW_HOURS < 1 ||
  MFA_GATE_WINDOW_HOURS > 8760
) {
  throw new Error("MFA_GATE_WINDOW_HOURS must be an integer between 1 and 8760");
}
const MFA_GATE_WINDOW_MS = MFA_GATE_WINDOW_HOURS * 3_600_000;

const WEBAUTHN_ORIGIN_URL = new URL(WEBAUTHN_ORIGIN);
if (
  !WEBAUTHN_RP_ID ||
  WEBAUTHN_RP_ID.length > 253 ||
  WEBAUTHN_RP_ID.includes("/") ||
  WEBAUTHN_RP_NAME.length === 0 ||
  WEBAUTHN_RP_NAME.length > 64 ||
  WEBAUTHN_ORIGIN_URL.origin !== WEBAUTHN_ORIGIN ||
  WEBAUTHN_ORIGIN_URL.hostname !== WEBAUTHN_RP_ID ||
  (WEBAUTHN_ORIGIN_URL.protocol !== "https:" &&
    !["localhost", "127.0.0.1"].includes(WEBAUTHN_ORIGIN_URL.hostname))
) {
  throw new Error("Invalid WebAuthn RP or origin configuration");
}

const DEFAULT_OAUTH_REDIRECT =
  env("OAUTH_REDIRECT_URL") || "http://localhost:5173/";
const AVATAR_BUCKET = "avatars";
const MAX_AVATAR_SIZE = 2 * 1024 * 1024;

// ============================================================
// CONFIGURATION STRIPE
// ============================================================
const STRIPE_SECRET_KEY = env("STRIPE_SECRET_KEY");
const STRIPE_WEBHOOK_SECRET = env("STRIPE_WEBHOOK_SECRET");
const APP_URL = (env("APP_URL") || "http://localhost:5173").replace(/\/+$/, "");
const PASSWORD_RESET_REDIRECT_URL =
  env("PASSWORD_RESET_REDIRECT_URL") || `${APP_URL}/#/reset-password`;
const RECOVERY_TOKEN_MAX_AGE_SEC = 60 * 60;

const STRIPE_PRICES = {
  starter: {
    monthly: env("STRIPE_PRICE_STARTER_MONTHLY"),
    annual: env("STRIPE_PRICE_STARTER_ANNUAL"),
  },
  pro: {
    monthly: env("STRIPE_PRICE_PRO_MONTHLY"),
    annual: env("STRIPE_PRICE_PRO_ANNUAL"),
  },
  enterprise: {
    monthly: env("STRIPE_PRICE_ENTERPRISE_MONTHLY"),
    annual: env("STRIPE_PRICE_ENTERPRISE_ANNUAL"),
  },
};
const PLAN_NAMES = {
  starter: "Starter",
  pro: "Professional",
  enterprise: "Enterprise",
};
const PRICE_TO_PLAN = new Map();
for (const [planKey, periods] of Object.entries(STRIPE_PRICES)) {
  for (const priceId of Object.values(periods)) {
    if (priceId) PRICE_TO_PLAN.set(priceId, planKey);
  }
}
function planDetails(priceId, metadataPlan) {
  let key = priceId ? PRICE_TO_PLAN.get(priceId) : undefined;
  if (!key) {
    const fromMetadata = String(metadataPlan || "").toLowerCase();
    if (Object.hasOwn(PLAN_NAMES, fromMetadata)) key = fromMetadata;
  }
  return {
    plan: key || null,
    plan_key: key || null,
    plan_name: key ? PLAN_NAMES[key] : null,
  };
}

const STRIPE_SUCCESS_URL = `${APP_URL}/#/account?checkout=success&session_id={CHECKOUT_SESSION_ID}`;
const STRIPE_CANCEL_URL = `${APP_URL}/#/pricing?checkout=cancel`;
const STRIPE_PORTAL_RETURN_URL = `${APP_URL}/#/account`;
const stripe = STRIPE_SECRET_KEY
  ? new Stripe(STRIPE_SECRET_KEY, {
      apiVersion: "2024-06-20",
      maxNetworkRetries: 2,
      timeout: 20_000,
    })
  : null;

// ============================================================
// CONFIGURATION TIKTOK
// ============================================================
const TIKTOK_CLIENT_KEY = env("TIKTOK_CLIENT_KEY");
const TIKTOK_CLIENT_SECRET = env("TIKTOK_CLIENT_SECRET");
const TIKTOK_REDIRECT_URI =
  env("TIKTOK_REDIRECT_URI") || `${APP_URL}/tiktok/callback`;
const TIKTOK_SCOPES = "user.info.basic,video.publish,video.upload";
const TIKTOK_API = "https://open.tiktokapis.com";
const MAX_VIDEO_SIZE = 100 * 1024 * 1024;
const TIKTOK_PRIVACY_LEVELS = new Set([
  "PUBLIC_TO_EVERYONE",
  "MUTUAL_FOLLOW_FRIENDS",
  "FOLLOWER_OF_CREATOR",
  "SELF_ONLY",
]);
const TIKTOK_AUDITED = env("TIKTOK_AUDITED") === "1";
const TIKTOK_SANDBOX = !TIKTOK_AUDITED;
const TIKTOK_FORCE_DRAFT = env("TIKTOK_FORCE_DRAFT") === "1";
const tiktokEnabled = Boolean(TIKTOK_CLIENT_KEY && TIKTOK_CLIENT_SECRET);

function tiktokCapabilities() {
  return {
    audited: TIKTOK_AUDITED,
    sandbox: TIKTOK_SANDBOX,
    force_draft: TIKTOK_FORCE_DRAFT,
    can_direct_post: TIKTOK_AUDITED && !TIKTOK_FORCE_DRAFT,
    forced_privacy_level:
      TIKTOK_AUDITED && !TIKTOK_FORCE_DRAFT ? null : "SELF_ONLY",
    photos_mode:
      TIKTOK_AUDITED && !TIKTOK_FORCE_DRAFT ? "direct_or_draft" : "draft_only",
    testers_only_auth: TIKTOK_SANDBOX,
  };
}

const TIKTOK_WEBHOOK_TOLERANCE_SEC = (() => {
  const raw = env("TIKTOK_WEBHOOK_TOLERANCE_SEC");
  const value = raw ? Number(raw) : Number.NaN;
  return Number.isFinite(value) && value >= 0 ? value : 300;
})();

const TIKTOK_VERIFICATION_NAME = (
  env("TIKTOK_VERIFICATION_FILE") ||
  "tiktok-developers-site-verification=mRJN1EDyG6GdEuRBeOe9A5VyNF5FZTlU"
).replace(/\.txt$/i, "");

function resolvePublicApiUrl() {
  const candidates = [
    ["PUBLIC_API_URL", env("PUBLIC_API_URL")],
    ["VITE_API_BASE_URL", env("VITE_API_BASE_URL")],
    [
      "RAILWAY_PUBLIC_DOMAIN",
      env("RAILWAY_PUBLIC_DOMAIN")
        ? `https://${env("RAILWAY_PUBLIC_DOMAIN")}`
        : undefined,
    ],
    ["RENDER_EXTERNAL_URL", env("RENDER_EXTERNAL_URL")],
  ];
  for (const [source, raw] of candidates) {
    if (!raw) continue;
    const value = raw
      .replace(/\/+$/, "")
      .replace(/\/api$/i, "")
      .replace(/\/+$/, "");
    try {
      const parsed = new URL(value);
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
        return { url: value, source };
      }
    } catch {
      // ignore
    }
  }
  return { url: "", source: null };
}

const { url: PUBLIC_API_URL, source: PUBLIC_API_URL_SOURCE } =
  resolvePublicApiUrl();

const TIKTOK_MEDIA_BUCKET = "tiktok-media";
const TIKTOK_MEDIA_TTL_MS = 2 * 60 * 60 * 1000;
const MAX_TIKTOK_PHOTOS = 35;
const MAX_PHOTO_SIZE = 10 * 1024 * 1024;
const MAX_PHOTOS_TOTAL = 80 * 1024 * 1024;

// ============================================================
// ✅ CONFIGURATION POST MEDIA (intégration /api/posts)
// ============================================================
const POST_MEDIA_BUCKET = "post-media";
const MAX_POST_FILES = 60;
const MAX_POST_FILE_SIZE = 100 * 1024 * 1024;
const MAX_POST_UPLOAD_TOTAL =
  (Number.isFinite(Number(env("MAX_POST_UPLOAD_TOTAL_MB"))) && Number(env("MAX_POST_UPLOAD_TOTAL_MB")) > 0
    ? Number(env("MAX_POST_UPLOAD_TOTAL_MB"))
    : 500) *
  1024 *
  1024;
const POSTS_PUBLISH_INTERVAL_MS = 30_000;

function publicApiLooksLikeFrontend() {
  if (!PUBLIC_API_URL) return false;
  try {
    const apiHost = new URL(PUBLIC_API_URL).host;
    const appHost = new URL(APP_URL).host;
    return apiHost === appHost || apiHost.endsWith(".vercel.app");
  } catch {
    return false;
  }
}

function publicApiSourceLabel(source) {
  return source || "URL publique";
}

// ============================================================
// CONFIGURATION PINTEREST
// ============================================================
const PINTEREST_APP_ID = env("PINTEREST_APP_ID");
const PINTEREST_APP_SECRET = env("PINTEREST_APP_SECRET");
const PINTEREST_REDIRECT_URI =
  env("PINTEREST_REDIRECT_URI") || `${APP_URL}/pinterest/callback`;
const PINTEREST_SCOPES =
  env("PINTEREST_SCOPES") ||
  "user_accounts:read,boards:read,boards:write,pins:read,pins:write";
const PINTEREST_PROD_API_BASE = "https://api.pinterest.com/v5";
const PINTEREST_SANDBOX_API_BASE = "https://api-sandbox.pinterest.com/v5";
const trimSlashes = (value) => String(value).trim().replace(/\/+$/, "");
const isSandboxUrl = (value) => /sandbox/i.test(String(value));
const PINTEREST_AUTH_URL =
  env("PINTEREST_AUTH_URL") || "https://www.pinterest.com/oauth/";
const PINTEREST_API_BASE = trimSlashes(
  env("PINTEREST_API_BASE") || PINTEREST_SANDBOX_API_BASE
);
const PINTEREST_ENVIRONMENT = isSandboxUrl(PINTEREST_API_BASE)
  ? "sandbox"
  : "production";
const PINTEREST_OAUTH_BASE = trimSlashes(
  env("PINTEREST_OAUTH_BASE") ||
    (PINTEREST_ENVIRONMENT === "sandbox"
      ? PINTEREST_SANDBOX_API_BASE
      : PINTEREST_PROD_API_BASE)
);
const pinterestEnabled = Boolean(PINTEREST_APP_ID && PINTEREST_APP_SECRET);

const pinterestConfigError = (() => {
  for (const [label, value] of [
    ["PINTEREST_API_BASE", PINTEREST_API_BASE],
    ["PINTEREST_OAUTH_BASE", PINTEREST_OAUTH_BASE],
    ["PINTEREST_AUTH_URL", PINTEREST_AUTH_URL],
  ]) {
    try {
      const parsed = new URL(value);
      if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
        return `${label} invalide`;
      }
    } catch {
      return `${label} invalide`;
    }
  }
  if (isSandboxUrl(PINTEREST_OAUTH_BASE) !== isSandboxUrl(PINTEREST_API_BASE)) {
    return "PINTEREST_API_BASE et PINTEREST_OAUTH_BASE ne sont pas du même environnement (sandbox / production)";
  }
  return null;
})();
const pinterestUsable = pinterestEnabled && !pinterestConfigError;

// ============================================================
// CONFIGURATION YOUTUBE
// ============================================================
const YOUTUBE_CLIENT_ID = env("YOUTUBE_CLIENT_ID");
const YOUTUBE_CLIENT_SECRET = env("YOUTUBE_CLIENT_SECRET");
const YOUTUBE_REDIRECT_URI =
  env("YOUTUBE_REDIRECT_URI") || `${APP_URL}/youtube/callback`;
const YOUTUBE_SCOPES = (
  env("YOUTUBE_SCOPES") ||
  "https://www.googleapis.com/auth/youtube.readonly https://www.googleapis.com/auth/youtube.upload https://www.googleapis.com/auth/youtube.force-ssl https://www.googleapis.com/auth/yt-analytics.readonly"
)
  .split(/[\s,]+/)
  .filter(Boolean)
  .join(" ");
const GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth";
const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
const GOOGLE_REVOKE_URL = "https://oauth2.googleapis.com/revoke";
const YOUTUBE_API_BASE = "https://www.googleapis.com/youtube/v3";
const YOUTUBE_ANALYTICS_API = "https://youtubeanalytics.googleapis.com/v2/reports";
const youtubeEnabled = Boolean(YOUTUBE_CLIENT_ID && YOUTUBE_CLIENT_SECRET);
const YOUTUBE_UPLOAD_URL = "https://www.googleapis.com/upload/youtube/v3/videos";
const YOUTUBE_CHUNK_SIZE = 8 * 1024 * 1024;
const YOUTUBE_PRIVACY_LEVELS = new Set(["public", "unlisted", "private"]);
const YOUTUBE_TITLE_MAX = 100;
const YOUTUBE_DESCRIPTION_MAX_BYTES = 5000;
const YOUTUBE_UPLOAD_SCOPE = "https://www.googleapis.com/auth/youtube.upload";
const YOUTUBE_READ_SCOPES = [
  "https://www.googleapis.com/auth/youtube.readonly",
  "https://www.googleapis.com/auth/youtube.force-ssl",
];
const YOUTUBE_FORCE_SSL_SCOPE =
  "https://www.googleapis.com/auth/youtube.force-ssl";
const YOUTUBE_ANALYTICS_SCOPE = "https://www.googleapis.com/auth/yt-analytics.readonly";
const YOUTUBE_ID_PATTERN = /^[\w-]{1,64}$/;
const YOUTUBE_COMMENT_ID_PATTERN = /^[\w.-]{1,128}$/;
const YOUTUBE_COMMENT_FILTERS = new Set(["all", "unanswered", "answered", "unread"]);

// ============================================================
// CONFIGURATION GOOGLE DRIVE
// ============================================================
const GDRIVE_CLIENT_ID = env("GOOGLE_DRIVE_CLIENT_ID") || YOUTUBE_CLIENT_ID;
const GDRIVE_CLIENT_SECRET = env("GOOGLE_DRIVE_CLIENT_SECRET") || YOUTUBE_CLIENT_SECRET;
const GDRIVE_REDIRECT_URI =
  env("GOOGLE_DRIVE_REDIRECT_URI") || `${APP_URL}/googledrive/callback`;
const GDRIVE_SCOPES = (
  env("GOOGLE_DRIVE_SCOPES") ||
  "https://www.googleapis.com/auth/drive.file https://www.googleapis.com/auth/drive.readonly"
)
  .split(/[\s,]+/)
  .filter(Boolean)
  .join(" ");
const GDRIVE_API = "https://www.googleapis.com/drive/v3";
const GDRIVE_UPLOAD_URL = "https://www.googleapis.com/upload/drive/v3/files";
const MAX_GDRIVE_UPLOAD = 100 * 1024 * 1024;
const gdriveEnabled = Boolean(GDRIVE_CLIENT_ID && GDRIVE_CLIENT_SECRET);

// ============================================================
// CONFIGURATION GOOGLE PHOTOS (Picker API)
// ============================================================
const GPHOTOS_CLIENT_ID = env("GOOGLE_PHOTOS_CLIENT_ID") || GDRIVE_CLIENT_ID;
const GPHOTOS_CLIENT_SECRET = env("GOOGLE_PHOTOS_CLIENT_SECRET") || GDRIVE_CLIENT_SECRET;
const GPHOTOS_REDIRECT_URI =
  env("GOOGLE_PHOTOS_REDIRECT_URI") || `${APP_URL}/googlephotos/callback`;
const GPHOTOS_SCOPES = "https://www.googleapis.com/auth/photospicker.mediaitems.readonly";
const GPHOTOS_PICKER_API = "https://photospicker.googleapis.com/v1";
const MAX_GPHOTOS_DOWNLOAD = 100 * 1024 * 1024;
const GPHOTOS_SESSION_ID = /^[\w.~-]{1,256}$/;
const gphotosEnabled = Boolean(GPHOTOS_CLIENT_ID && GPHOTOS_CLIENT_SECRET);

// ============================================================
// CONFIGURATION CANVA
// ============================================================
const CANVA_CLIENT_ID = env("CANVA_CLIENT_ID");
const CANVA_CLIENT_SECRET = env("CANVA_CLIENT_SECRET");
const CANVA_REDIRECT_URI =
  env("CANVA_REDIRECT_URI") || `${APP_URL}/canva/callback`;
const CANVA_SCOPES =
  env("CANVA_SCOPES") ||
  "design:content:read design:content:write design:meta:read profile:read";
const CANVA_API_BASE = "https://api.canva.com/rest/v1";
const CANVA_AUTH_URL = "https://www.canva.com/api/oauth/authorize";
const canvaEnabled = Boolean(CANVA_CLIENT_ID && CANVA_CLIENT_SECRET);

// ============================================================
// CONFIGURATION DROPBOX
// ============================================================
const DROPBOX_APP_KEY = env("DROPBOX_APP_KEY");
const DROPBOX_APP_SECRET = env("DROPBOX_APP_SECRET");
const DROPBOX_REDIRECT_URI =
  env("DROPBOX_REDIRECT_URI") || `${APP_URL}/dropbox/callback`;
const DROPBOX_SCOPES = (
  env("DROPBOX_SCOPES") ||
  "account_info.read files.metadata.read files.content.read files.content.write"
)
  .split(/[\s,]+/)
  .filter(Boolean)
  .join(" ");
const DROPBOX_AUTH_URL = "https://www.dropbox.com/oauth2/authorize";
const DROPBOX_TOKEN_URL = "https://api.dropboxapi.com/oauth2/token";
const DROPBOX_API = "https://api.dropboxapi.com/2";
const DROPBOX_CONTENT_API = "https://content.dropboxapi.com/2";
const MAX_DROPBOX_UPLOAD = 100 * 1024 * 1024;
const dropboxEnabled = Boolean(DROPBOX_APP_KEY && DROPBOX_APP_SECRET);

// ============================================================
// CONFIGURATION INSTAGRAM (Unified Login / Facebook Login for Business + direct fallback)
// ============================================================
const INSTAGRAM_APP_ID = env("INSTAGRAM_APP_ID");
const INSTAGRAM_APP_SECRET = env("INSTAGRAM_APP_SECRET");
const META_APP_ID = env("META_APP_ID");
const META_APP_SECRET = env("META_APP_SECRET");
const META_IG_CONFIG_ID = env("META_IG_CONFIG_ID");
const INSTAGRAM_GRAPH_API = "https://graph.facebook.com/v26.0";
const INSTAGRAM_DIRECT_GRAPH_API = "https://graph.instagram.com";
const INSTAGRAM_DIRECT_AUTHORIZE_URL = "https://www.instagram.com/oauth/authorize";
const INSTAGRAM_DIRECT_TOKEN_URL = "https://api.instagram.com/oauth/access_token";
const INSTAGRAM_REDIRECT_URI =
  env("INSTAGRAM_REDIRECT_URI") ||
  (PUBLIC_API_URL ? `${PUBLIC_API_URL}/api/instagram/callback` : null);
const instagramDirectEnabled = Boolean(
  INSTAGRAM_APP_ID && INSTAGRAM_APP_SECRET && INSTAGRAM_REDIRECT_URI
);
const instagramUnifiedLoginEnabled = Boolean(
  META_APP_ID && META_APP_SECRET && META_IG_CONFIG_ID && INSTAGRAM_REDIRECT_URI
);
const instagramEnabled = instagramDirectEnabled || instagramUnifiedLoginEnabled;
const THREADS_APP_ID = env("THREADS_APP_ID");
const THREADS_APP_SECRET = env("THREADS_APP_SECRET");
const THREADS_REDIRECT_URI = env("THREADS_REDIRECT_URI") || `${APP_URL}/auth/threads/callback`;
const THREADS_SCOPES = (env("THREADS_SCOPES") || "threads_basic,threads_content_publish")
  .split(/[\s,]+/).filter(Boolean).join(",");
// Base sans version pour les endpoints OAuth (oauth/access_token, access_token,
// refresh_access_token) ; base versionnée (v1.0 par défaut) pour l'API Graph
// (/me, /{id}/threads, /{id}/threads_publish…), comme dans la doc Meta.
const THREADS_API = String(env("THREADS_API_BASE") || "https://graph.threads.net")
  .replace(/\/+$/, "").replace(/\/v\d+(\.\d+)?$/, "");
const THREADS_GRAPH_API = THREADS_API + "/" + (env("THREADS_API_VERSION") || "v1.0").replace(/^\/+|\/+$/g, "");
const threadsEnabled = Boolean(THREADS_APP_ID && THREADS_APP_SECRET && THREADS_REDIRECT_URI);

/* Additional social publishing providers. Credentials are supplied as Render
 * environment variables; end-user tokens are stored encrypted in Supabase. */
const META_GRAPH_API = `https://graph.facebook.com/${env("META_GRAPH_API_VERSION") || "v27.0"}`;
const FACEBOOK_REDIRECT_URI = env("FACEBOOK_REDIRECT_URI") || `${APP_URL}/auth/facebook/callback`;
const FACEBOOK_ENABLED = Boolean(META_APP_ID && META_APP_SECRET && FACEBOOK_REDIRECT_URI);

const LINKEDIN_CLIENT_ID = env("LINKEDIN_CLIENT_ID");
const LINKEDIN_CLIENT_SECRET = env("LINKEDIN_CLIENT_SECRET");
const LINKEDIN_REDIRECT_URI = env("LINKEDIN_REDIRECT_URI") || `${APP_URL}/auth/linkedin/callback`;
const LINKEDIN_API_VERSION = env("LINKEDIN_API_VERSION") || "202609";
const LINKEDIN_ENABLED = Boolean(LINKEDIN_CLIENT_ID && LINKEDIN_CLIENT_SECRET && LINKEDIN_REDIRECT_URI);

const X_CLIENT_ID = env("X_CLIENT_ID");
const X_CLIENT_SECRET = env("X_CLIENT_SECRET");
const X_REDIRECT_URI = env("X_REDIRECT_URI") || `${APP_URL}/auth/x/callback`;
const X_ENABLED = Boolean(X_CLIENT_ID && X_REDIRECT_URI);


const MASTODON_REDIRECT_URI = env("MASTODON_REDIRECT_URI") || `${APP_URL}/auth/mastodon/callback`;
const MASTODON_ENABLED = Boolean(MASTODON_REDIRECT_URI);
const BLUESKY_PDS_URL = String(env("BLUESKY_PDS_URL") || "https://bsky.social").replace(/\/+$/, "");
const SOCIAL_MANAGED_PROVIDERS = ["facebook", "linkedin", "x", "bluesky", "mastodon"];


// Erreur la plus fréquente avec Threads : utiliser l'App ID « principal » de
// l'app Meta au lieu du « Threads App ID » (Cas d'usage > Threads > Paramètres).
// Meta répond alors « Invalid parameter » à l'échange du code.
const threadsConfigWarnings = [];
if (THREADS_APP_ID && !/^\d+$/.test(THREADS_APP_ID)) {
  threadsConfigWarnings.push("THREADS_APP_ID doit être un identifiant numérique (le « Threads App ID »).");
}
if (THREADS_APP_ID && (THREADS_APP_ID === META_APP_ID || THREADS_APP_ID === INSTAGRAM_APP_ID)) {
  threadsConfigWarnings.push("THREADS_APP_ID est identique à l'App ID Meta/Instagram : utilisez le « Threads App ID » et le « Threads App Secret » de l'app.");
}
if (THREADS_APP_SECRET && (THREADS_APP_SECRET === META_APP_SECRET || THREADS_APP_SECRET === INSTAGRAM_APP_SECRET)) {
  threadsConfigWarnings.push("THREADS_APP_SECRET est identique au secret Meta/Instagram : utilisez le « Threads App Secret ».");
}
for (const warning of threadsConfigWarnings) console.warn("[threads:config]", warning);

// Transforme une réponse d'erreur Meta/Threads en message lisible, en gardant
// le détail utile (error_user_msg, code, sous-code) au lieu du seul
// « Invalid parameter ».
function threadsErrorMessage(data, fallback) {
  const err = data?.error && typeof data.error === "object" ? data.error : null;
  const base = err?.error_user_msg || err?.message || data?.error_message ||
    (typeof data?.error === "string" ? data.error : "") || fallback;
  const code = err?.code ?? data?.error_code;
  const subcode = err?.error_subcode;
  const title = err?.error_user_title && err.error_user_title !== base ? err.error_user_title + " — " : "";
  const suffix = code ? ` (code ${code}${subcode ? "/" + subcode : ""})` : "";
  return String(title + base + suffix);
}

// Domaine de repli : Meta documente désormais graph.threads.com, l'ancien
// graph.threads.net reste en service. On tente l'autre si le premier refuse.
const THREADS_API_FALLBACK = THREADS_API.includes("graph.threads.net")
  ? THREADS_API.replace("graph.threads.net", "graph.threads.com")
  : THREADS_API.includes("graph.threads.com")
  ? THREADS_API.replace("graph.threads.com", "graph.threads.net")
  : null;

// Conseil concret à ajouter aux erreurs Meta connues.
function threadsHint(message) {
  const m = String(message || "");
  if (/API access blocked|5258005/i.test(m)) {
    return " Meta bloque l'accès API de l'app : dans le tableau de bord Meta, vérifie qu'aucune restriction n'est signalée (Alertes / Qualité de l'app), que les permissions threads_basic et threads_content_publish sont actives, et, si l'app est en mode développement, que ton compte Threads est ajouté comme testeur et a accepté l'invitation (Threads > Paramètres > Compte > Autorisations du site web > Invitations).";
  }
  if (/1349245|not accepted the invite/i.test(m)) {
    return " Accepte l'invitation testeur dans Threads > Paramètres > Compte > Autorisations du site web > Invitations, puis réessaie.";
  }
  if (/redirect_uri/i.test(m)) {
    return " L'adresse de retour enregistrée dans Meta (cas d'usage Threads > Paramètres) doit être exactement THREADS_REDIRECT_URI.";
  }
  if (/used_authorization_code|4279030|expired_authorization_code/i.test(m)) {
    return " Relance simplement la connexion depuis la page Channels.";
  }
  if (/\(code 190|access token|session has expired/i.test(m)) {
    return " La connexion Threads a expiré : reconnecte le compte depuis la page Channels.";
  }
  if (/\(code (4|17|32|613)\b|rate limit|too many/i.test(m)) {
    return " Limite de requêtes Threads atteinte : réessaie dans quelques minutes.";
  }
  return "";
}

// Échange un jeton court (1 h) contre un jeton longue durée (60 j). Essaie le
// domaine configuré puis le domaine de repli. Renvoie null en cas d'échec.
async function exchangeThreadsLongLivedToken(shortToken) {
  let lastError = null;
  for (const base of [THREADS_API, THREADS_API_FALLBACK].filter(Boolean)) {
    const longUrl = new URL(base + "/access_token");
    longUrl.search = new URLSearchParams({
      grant_type: "th_exchange_token", client_secret: THREADS_APP_SECRET, access_token: shortToken,
    }).toString();
    try {
      const result = await fetchJson(longUrl.toString(), {}, 20000);
      if (result.response.ok && result.data?.access_token && Number(result.data?.expires_in)) {
        return { token: result.data.access_token, expiresIn: Number(result.data.expires_in), error: null };
      }
      lastError = threadsErrorMessage(result.data, "Threads long-lived token exchange failed");
      console.warn("[threads] long-lived exchange failed on", base, result.response.status, JSON.stringify(result.data || {}).slice(0, 500));
    } catch (error) {
      lastError = error?.message || "Threads long-lived token exchange failed";
      console.warn("[threads] long-lived exchange error on", base, lastError);
    }
  }
  return { token: null, expiresIn: 0, error: lastError };
}

// Durée de vie d'un jeton court Threads (1 h) quand Meta ne la donne pas.
const THREADS_SHORT_TOKEN_TTL_S = 3600;


// ============================================================
// CONFIGURATION TAGS
// ============================================================
const MAX_TAGS_PER_USER = Math.max(1, Number(env("MAX_TAGS_PER_USER") || 100));
const TAG_NAME_MAX = 50;
const TAG_COLOR_PATTERN = /^#[0-9a-f]{6}$/i;
const TAG_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

// ============================================================
// CONFIGURATION GROUPES (colonnes du board Create)
// ============================================================
const MAX_GROUPS_PER_USER = Math.max(1, Number(env("MAX_GROUPS_PER_USER") || 50));
const GROUP_NAME_MAX = 50;
const GROUP_RESERVED_NAMES = new Set(["unassigned"]);

// ------------------------------------------------------------
// BLOC 1 — Configuration des saved replies
// ------------------------------------------------------------
const MAX_SAVED_REPLIES_PER_USER = Math.max(
  1,
  Number(env("MAX_SAVED_REPLIES_PER_USER") || 100)
);
const SAVED_REPLY_NAME_MAX = 100;
const SAVED_REPLY_CONTENT_MAX = 1000;
const SAVED_REPLY_ID_PATTERN = TAG_ID_PATTERN;

// ============================================================
// SECRETS : SIGNATURE DU STATE OAUTH + CHIFFREMENT DES TOKENS
// ============================================================
let OAUTH_STATE_SECRET =
  env("OAUTH_STATE_SECRET") ||
  META_APP_SECRET ||
  TIKTOK_CLIENT_SECRET ||
  INSTAGRAM_APP_SECRET ||
  PINTEREST_APP_SECRET ||
  YOUTUBE_CLIENT_SECRET ||
  CANVA_CLIENT_SECRET ||
  DROPBOX_APP_SECRET ||
  THREADS_APP_SECRET;
if (!OAUTH_STATE_SECRET && !IS_PRODUCTION) {
  OAUTH_STATE_SECRET = crypto.randomBytes(32).toString("hex");
}

const TOKEN_ENCRYPTION_KEY = env("TOKEN_ENCRYPTION_KEY")
  ? crypto.createHash("sha256").update(env("TOKEN_ENCRYPTION_KEY")).digest()
  : null;
const TOKEN_ENCRYPTION_REQUIRED = IS_PRODUCTION || Boolean(env("RENDER"));
const ENC_PREFIX = "enc:v1:";

function encryptSecret(value) {
  if (!value) return value ?? null;
  if (!TOKEN_ENCRYPTION_KEY) {
    if (TOKEN_ENCRYPTION_REQUIRED) {
      throw new Error(
        "TOKEN_ENCRYPTION_KEY must be configured on the production host before storing OAuth tokens"
      );
    }
    return value;
  }
  if (String(value).startsWith(ENC_PREFIX)) return value;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", TOKEN_ENCRYPTION_KEY, iv);
  const encrypted = Buffer.concat([
    cipher.update(String(value), "utf8"),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return ENC_PREFIX + Buffer.concat([iv, tag, encrypted]).toString("base64url");
}

function decryptSecret(value) {
  if (!value) return value ?? null;
  if (!String(value).startsWith(ENC_PREFIX)) return value;
  if (!TOKEN_ENCRYPTION_KEY) {
    throw new Error("TOKEN_ENCRYPTION_KEY is required to read encrypted tokens");
  }
  const raw = Buffer.from(String(value).slice(ENC_PREFIX.length), "base64url");
  const iv = raw.subarray(0, 12);
  const tag = raw.subarray(12, 28);
  const data = raw.subarray(28);
  const decipher = crypto.createDecipheriv("aes-256-gcm", TOKEN_ENCRYPTION_KEY, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]).toString("utf8");
}

function decryptTokenRow(row) {
  if (!row) return null;
  try {
    return {
      ...row,
      access_token: decryptSecret(row.access_token),
      refresh_token: decryptSecret(row.refresh_token),
    };
  } catch (error) {
    console.error("Token decryption failed:", error.message);
    return { ...row, access_token: null, refresh_token: null };
  }
}

// ============================================================
// VÉRIFICATION SUPABASE
// ============================================================
const missingVars = [
  ["SUPABASE_URL", SUPABASE_URL],
  ["SUPABASE_ANON_KEY", SUPABASE_ANON_KEY],
  ["SUPABASE_SERVICE_ROLE_KEY", SUPABASE_SERVICE_ROLE_KEY],
]
  .filter(([, value]) => !value)
  .map(([name]) => name);

if (missingVars.length > 0) {
  console.error("");
  console.error("Supabase non configuré. Variables manquantes :");
  for (const name of missingVars) console.error(` - ${name}`);
  console.error("");
  process.exit(1);
}

try {
  const parsed = new URL(SUPABASE_URL);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Protocole invalide");
  }
} catch {
  console.error("");
  console.error("SUPABASE_URL invalide :", JSON.stringify(SUPABASE_URL));
  console.error("");
  process.exit(1);
}

const SUPABASE_BASE_URL = SUPABASE_URL.replace(/\/+$/, "");
const SUPABASE_AUTH_BASE = `${SUPABASE_BASE_URL}/auth/v1`;

// ============================================================
// FAIL-FAST PRODUCTION
// ============================================================
if (IS_PRODUCTION) {
  const fatalMissing = [];
  if (!env("APP_URL") || APP_URL.startsWith("http://localhost")) {
    fatalMissing.push("APP_URL (URL du frontend de production)");
  }
  if (
    !env("OAUTH_REDIRECT_URL") ||
    DEFAULT_OAUTH_REDIRECT.startsWith("http://localhost")
  ) {
    fatalMissing.push("OAUTH_REDIRECT_URL");
  }
  if (!OAUTH_STATE_SECRET) {
    fatalMissing.push("OAUTH_STATE_SECRET (ou au moins un secret client OAuth)");
  }
  if (fatalMissing.length > 0) {
    console.error("");
    console.error("❌ Configuration de production incomplète :");
    for (const name of fatalMissing) console.error(` - ${name}`);
    console.error("");
    process.exit(1);
  }
}

// ============================================================
// CLIENTS SUPABASE
// ============================================================
const serverAuthOptions = {
  persistSession: false,
  autoRefreshToken: false,
  detectSessionInUrl: false,
};
const supabase = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
  auth: serverAuthOptions,
});
const supabaseAdmin = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, {
  auth: serverAuthOptions,
});
const supabaseOAuth = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
  auth: { ...serverAuthOptions, flowType: "implicit" },
});

// ============================================================
// RATE LIMITING (en mémoire)
// ============================================================
const TRUST_PROXY = env("TRUST_PROXY") === "1" || IS_PRODUCTION;
const TRUST_PROXY_HOPS = (() => {
  const n = Number(env("TRUST_PROXY_HOPS"));
  return Number.isSafeInteger(n) && n >= 1 ? n : 1;
})();

function getClientIp(req) {
  const forwarded = req.headers["x-forwarded-for"];
  if (TRUST_PROXY && typeof forwarded === "string") {
    const parts = forwarded
      .split(",")
      .map((part) => part.trim())
      .filter(Boolean);
    if (parts.length > 0) {
      return parts[Math.max(0, parts.length - TRUST_PROXY_HOPS)];
    }
  }
  return req.socket?.remoteAddress || "unknown";
}

function authAttemptKey(subjectType, subject, ip) {
  return crypto
    .createHmac("sha256", SUPABASE_SERVICE_ROLE_KEY)
    .update(`${subjectType}\0${subject}\0${ip}`)
    .digest("hex");
}

function authAttemptRateLimitError(retryAfter) {
  return new HttpError(
    429,
    "Too many failed authentication attempts. Please try again later.",
    "RATE_LIMITED",
    { "Retry-After": String(retryAfter) },
    retryAfter
  );
}

// ------------------------------------------------------------
// Fallback mémoire : rate limiting des tentatives d'authentification
// ------------------------------------------------------------
const authAttemptsMemory = new Map();
const AUTH_ATTEMPT_MAX = 5;
const AUTH_ATTEMPT_WINDOW_MS = 15 * 60 * 1000;
const AUTH_ATTEMPT_BLOCK_MS = 15 * 60 * 1000;

function checkAuthAttemptLimitMemory(attemptKey) {
  const now = Date.now();
  const entry = authAttemptsMemory.get(attemptKey);
  if (!entry) return;
  if (entry.blockedUntil && entry.blockedUntil > now) {
    throw authAttemptRateLimitError(
      Math.ceil((entry.blockedUntil - now) / 1000)
    );
  }
  if (now - entry.firstAt > AUTH_ATTEMPT_WINDOW_MS) {
    authAttemptsMemory.delete(attemptKey);
    return;
  }
  if (entry.count >= AUTH_ATTEMPT_MAX) {
    entry.blockedUntil = now + AUTH_ATTEMPT_BLOCK_MS;
    throw authAttemptRateLimitError(
      Math.ceil(AUTH_ATTEMPT_BLOCK_MS / 1000)
    );
  }
}

function recordAuthAttemptFailureMemory(attemptKey) {
  const now = Date.now();
  const entry = authAttemptsMemory.get(attemptKey);
  if (!entry || now - entry.firstAt > AUTH_ATTEMPT_WINDOW_MS) {
    authAttemptsMemory.set(attemptKey, {
      count: 1,
      firstAt: now,
      blockedUntil: null,
    });
    return;
  }
  entry.count += 1;
  entry.blockedUntil = null;
}

async function checkAuthAttemptLimit(attemptKey) {
  const { data, error } = await supabaseAdmin.rpc("auth_attempts_check", {
    p_attempt_key: attemptKey,
  });
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      console.warn(
        "[auth_attempts_check] migration manquante — fallback mémoire actif"
      );
      checkAuthAttemptLimitMemory(attemptKey);
      return;
    }
    throw dbError("auth_attempts_check", error);
  }
  const state = Array.isArray(data) ? data[0] : null;
  if (!state || typeof state.allowed !== "boolean") {
    throw dbError("auth_attempts_check", new Error("Invalid RPC response"));
  }
  if (!state.allowed) {
    const retryAfter = Number(state.retry_after);
    if (!Number.isSafeInteger(retryAfter) || retryAfter < 1) {
      throw dbError("auth_attempts_check", new Error("Invalid retry interval"));
    }
    throw authAttemptRateLimitError(retryAfter);
  }
}

async function recordAuthAttemptFailure(attemptKey) {
  const { error } = await supabaseAdmin.rpc("auth_attempts_record_failure", {
    p_attempt_key: attemptKey,
  });
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      recordAuthAttemptFailureMemory(attemptKey);
      return;
    }
    throw dbError("auth_attempts_record_failure", error);
  }
}

async function resetAuthAttemptFailures(attemptKey) {
  const { error } = await supabaseAdmin.rpc("auth_attempts_reset_success", {
    p_attempt_key: attemptKey,
  });
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      authAttemptsMemory.delete(attemptKey);
      return;
    }
    throw dbError("auth_attempts_reset_success", error);
  }
}

// ------------------------------------------------------------
// Rate limiters en mémoire
// ------------------------------------------------------------
function createRateLimiter({ windowMs, max, label, maxKeys = 50_000 }) {
  const hits = new Map();
  const cleaner = setInterval(() => {
    const cutoff = Date.now() - windowMs;
    for (const [key, timestamps] of hits) {
      const fresh = timestamps.filter((t) => t > cutoff);
      if (fresh.length === 0) hits.delete(key);
      else hits.set(key, fresh);
    }
  }, Math.min(windowMs, 5 * 60 * 1000));
  cleaner.unref?.();
  return {
    check(key) {
      const now = Date.now();
      const cutoff = now - windowMs;
      const timestamps = (hits.get(key) || []).filter((t) => t > cutoff);
      if (timestamps.length >= max) {
        const retryAfterMs = timestamps[0] + windowMs - now;
        console.warn(
          `[ratelimit:${label}] refusé (${timestamps.length}/${max} en ${windowMs / 1000}s)`
        );
        return { allowed: false, retryAfterSec: Math.ceil(retryAfterMs / 1000) };
      }
      timestamps.push(now);
      hits.delete(key);
      hits.set(key, timestamps);
      if (hits.size > maxKeys) {
        const oldest = hits.keys().next().value;
        hits.delete(oldest);
      }
      return { allowed: true, retryAfterSec: null };
    },
  };
}

const limiterStrict = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 10, label: "auth" });
const limiterRefresh = createRateLimiter({ windowMs: 10 * 60 * 1000, max: 30, label: "refresh" });
const limiterOauth = createRateLimiter({ windowMs: 10 * 60 * 1000, max: 30, label: "oauth" });
const limiterApi = createRateLimiter({ windowMs: 60 * 1000, max: 240, label: "api" });
const limiterAccount = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 10, label: "account" });
const limiterPublish = createRateLimiter({ windowMs: 60 * 60 * 1000, max: 20, label: "publish" });
const limiterPosts = createRateLimiter({ windowMs: 60 * 60 * 1000, max: 60, label: "posts" });
const limiterPasswordReset = createRateLimiter({ windowMs: 15 * 60 * 1000, max: 3, label: "password-reset" });
const limiterMedia = createRateLimiter({ windowMs: 60 * 1000, max: 600, label: "media" });
const limiterTiktokWebhook = createRateLimiter({ windowMs: 60 * 1000, max: 600, label: "tiktok-webhook" });
const limiterCanva = createRateLimiter({ windowMs: 10 * 60 * 1000, max: 40, label: "canva" });
const limiterDropbox = createRateLimiter({ windowMs: 10 * 60 * 1000, max: 120, label: "dropbox" });
const limiterGDrive = createRateLimiter({ windowMs: 10 * 60 * 1000, max: 120, label: "gdrive" });
const limiterGPhotos = createRateLimiter({ windowMs: 10 * 60 * 1000, max: 240, label: "gphotos" });
const limiterTags = createRateLimiter({ windowMs: 60 * 1000, max: 60, label: "tags" });
const limiterGroups = createRateLimiter({ windowMs: 60 * 1000, max: 60, label: "groups" });
const limiterYouTubeRead = createRateLimiter({
  windowMs: 60 * 1000,
  max: 60,
  label: "youtube-read",
});
const limiterYouTubeWrite = createRateLimiter({
  windowMs: 60 * 1000,
  max: 30,
  label: "youtube-write",
});
const limiterSavedReplies = createRateLimiter({
  windowMs: 60 * 1000,
  max: 60,
  label: "saved-replies",
});

function enforce(limiter, key) {
  const { allowed, retryAfterSec } = limiter.check(key);
  if (!allowed) {
    throw new HttpError(
      429,
      "Too many requests. Please try again later.",
      "RATE_LIMITED",
      retryAfterSec ? { "Retry-After": String(retryAfterSec) } : undefined,
      retryAfterSec
    );
  }
}

const STRICT_PATHS = new Set([
  "/api/auth/login",
  "/api/auth/check-verification",
  "/api/auth/signup",
  "/api/auth/forgot-password",
  "/api/auth/reset-password",
]);
const PROVIDER_AUTH_PATH = /^\/api\/(tiktok|pinterest|youtube|canva|dropbox|googledrive|googlephotos|instagram)\/auth\//;

function pickLimiter(pathname) {
  if (STRICT_PATHS.has(pathname)) return limiterStrict;
  if (pathname === "/api/auth/refresh") return limiterRefresh;
  if (pathname.startsWith("/api/auth/") || PROVIDER_AUTH_PATH.test(pathname)) {
    return limiterOauth;
  }
  return limiterApi;
}

// ============================================================
// CORS + EN-TÊTES DE SÉCURITÉ
// ============================================================
function normalizeOrigin(value) {
  return String(value || "")
    .trim()
    .replace(/\/+$/, "");
}
const DEFAULT_ALLOWED_ORIGINS = [
  "http://localhost:5173",
  "http://127.0.0.1:5173",
  "https://stone-prod.vercel.app",
];
const extraAllowedOrigins = (env("ALLOWED_ORIGINS") || "")
  .split(",")
  .map(normalizeOrigin)
  .filter(Boolean);
const allowedOrigins = new Set(
  [
    ...DEFAULT_ALLOWED_ORIGINS,
    APP_URL,
    ...extraAllowedOrigins.filter((origin) => origin !== "*"),
  ]
    .map(normalizeOrigin)
    .filter(Boolean)
);

function isOriginAllowed(origin) {
  if (!origin || typeof origin !== "string") return false;
  const normalized = normalizeOrigin(origin);
  // Liste exacte uniquement : pas de motif générique (voir ALLOWED_ORIGINS).
  return allowedOrigins.has(normalized);
}

const warnedRejectedOrigins = new Set();
const CORS_ALLOWED_HEADERS = "Content-Type, Authorization, X-Requested-With";

function setCorsHeaders(req, res) {
  const origin = req.headers.origin;
  res.setHeader("Vary", "Origin");
  if (origin) {
    if (isOriginAllowed(origin)) {
      res.setHeader("Access-Control-Allow-Origin", normalizeOrigin(origin));
      res.setHeader("Access-Control-Allow-Credentials", "true");
      res.setHeader("Access-Control-Expose-Headers", "Retry-After, X-Stone-Server");
    } else if (
      warnedRejectedOrigins.size < 100 &&
      !warnedRejectedOrigins.has(origin)
    ) {
      warnedRejectedOrigins.add(origin);
      console.warn(`[cors] Origine refusée : ${origin}`);
    }
  }
  res.setHeader(
    "Access-Control-Allow-Methods",
    "GET, POST, PUT, PATCH, DELETE, OPTIONS"
  );
  res.setHeader("Access-Control-Allow-Headers", CORS_ALLOWED_HEADERS);
  res.setHeader("Access-Control-Max-Age", "86400");
}

function setSecurityHeaders(res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Stone-Server", "1");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'none'; frame-ancestors 'none'"
  );
  if (IS_PRODUCTION) {
    res.setHeader(
      "Strict-Transport-Security",
      "max-age=31536000; includeSubDomains"
    );
  }
}

// ============================================================
// VALIDATION DU redirectTo
// ============================================================
function sanitizeRedirectTo(value) {
  if (typeof value !== "string" || !value.trim()) {
    return DEFAULT_OAUTH_REDIRECT;
  }
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return DEFAULT_OAUTH_REDIRECT;
    }
    if (!isOriginAllowed(parsed.origin)) {
      console.warn(`[oauth] redirectTo refusé : ${parsed.origin}`);
      return DEFAULT_OAUTH_REDIRECT;
    }
    return parsed.toString();
  } catch {
    return DEFAULT_OAUTH_REDIRECT;
  }
}

// ============================================================
// RÉPONSES + ERREURS
// ============================================================
function newRequestId() {
  return crypto.randomUUID().slice(0, 8);
}

const REFRESH_COOKIE_NAME = "__Host-stone_refresh";
const REFRESH_COOKIE_MAX_AGE_SECONDS = 60 * 60 * 24 * 30;

function refreshCookieHeader(refreshToken) {
  return `${REFRESH_COOKIE_NAME}=${encodeURIComponent(refreshToken)}; Path=/; Max-Age=${REFRESH_COOKIE_MAX_AGE_SECONDS}; HttpOnly; Secure; SameSite=Lax`;
}

function clearRefreshCookieHeader() {
  return `${REFRESH_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;
}

function readRequestCookie(req, name) {
  const header = typeof req.headers.cookie === "string" ? req.headers.cookie : "";
  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) continue;
    if (part.slice(0, separator).trim() !== name) continue;
    const value = part.slice(separator + 1).trim();
    try {
      return decodeURIComponent(value);
    } catch {
      return value;
    }
  }
  return null;
}

function sendJson(res, statusCode, data, extraHeaders) {
  if (res.headersSent) {
    res.end();
    return;
  }

  let responseData = data;
  const refreshToken =
    data && typeof data === "object" && data.session &&
    typeof data.session.refresh_token === "string"
      ? data.session.refresh_token
      : null;
  const headers = { ...(extraHeaders || {}) };

  // Le refresh token reste dans un cookie HttpOnly et n'est jamais exposé au JS.
  if (refreshToken && refreshToken.length <= 4096) {
    headers["Set-Cookie"] = refreshCookieHeader(refreshToken);
    responseData = { ...data, session: { ...data.session } };
    delete responseData.session.refresh_token;
  }

  const payload = JSON.stringify(responseData);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(payload),
    ...headers,
  });
  res.end(payload);
}

function internalErrorResponse(res, requestId, error, context) {
  console.error(`[${requestId}] ${context}:`, error);
  if (res.headersSent) {
    res.end();
    return;
  }
  const message =
    error && typeof error.message === "string" && error.message
      ? error.message
      : "Internal server error";
  sendJson(res, 500, {
    success: false,
    error: IS_PRODUCTION ? "Internal server error" : message,
    request_id: requestId,
  });
}

function redirectTo(res, location) {
  if (res.headersSent) return;
  res.writeHead(302, {
    Location: location,
    "Content-Length": "0",
  });
  res.end();
}

// ============================================================
// CORPS DES REQUÊTES
// ============================================================
const MAX_JSON_BODY = 1024 * 1024;

function tooLargeError(message = "Request body too large") {
  return new HttpError(413, message, "BODY_TOO_LARGE", { Connection: "close" });
}

function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const declared = Number(req.headers["content-length"] || 0);
    if (declared > maxBytes) {
      reject(tooLargeError());
      return;
    }
    const chunks = [];
    let size = 0;
    let done = false;
    const finish = (fn, arg) => {
      if (done) return;
      done = true;
      fn(arg);
    };
    req.on("data", (chunk) => {
      if (done) return;
      size += chunk.length;
      if (size > maxBytes) {
        finish(reject, tooLargeError());
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => finish(resolve, Buffer.concat(chunks)));
    req.on("error", (error) => finish(reject, error));
    req.on("close", () => {
      if (!req.complete) finish(reject, new HttpError(400, "Request aborted"));
    });
  });
}

async function getJsonBody(req) {
  const raw = await readBody(req, MAX_JSON_BODY);
  if (raw.length === 0) return {};
  try {
    const parsed = JSON.parse(raw.toString("utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? parsed
      : {};
  } catch {
    throw new HttpError(400, "Invalid JSON");
  }
}

const getRawBody = (req) => readBody(req, MAX_JSON_BODY);

// ============================================================
// MULTIPART
// ============================================================
function parseMultipart(req, { fileField, maxSize }) {
  return new Promise((resolve, reject) => {
    let bb;
    try {
      bb = busboy({
        headers: req.headers,
        limits: {
          fileSize: maxSize,
          files: 1,
          fields: 20,
          fieldSize: 16 * 1024,
          parts: 30,
        },
      });
    } catch {
      reject(new HttpError(400, "Invalid multipart request"));
      return;
    }
    const fields = {};
    const chunks = [];
    let fileFound = false;
    let tooLarge = false;
    let mimeType = "";
    let fileName = "";
    let settled = false;
    const settle = (fn, arg) => {
      if (settled) return;
      settled = true;
      fn(arg);
    };
    bb.on("file", (fieldname, file, info) => {
      if (fieldname !== fileField || fileFound) {
        file.resume();
        return;
      }
      fileFound = true;
      mimeType = info?.mimeType || "";
      fileName = info?.filename || "";
      file.on("data", (chunk) => chunks.push(chunk));
      file.on("limit", () => {
        tooLarge = true;
      });
    });
    bb.on("field", (name, value) => {
      fields[name] = value;
    });
    bb.on("filesLimit", () =>
      settle(reject, new HttpError(400, "Too many files"))
    );
    bb.on("partsLimit", () =>
      settle(reject, new HttpError(400, "Too many fields"))
    );
    bb.on("close", () => {
      if (tooLarge) {
        settle(reject, new HttpError(400, "File too large", "FILE_TOO_LARGE"));
        return;
      }
      if (!fileFound) {
        settle(reject, new HttpError(400, "No file", "NO_FILE"));
        return;
      }
      settle(resolve, {
        buffer: Buffer.concat(chunks),
        mimeType,
        fileName,
        fields,
      });
    });
    bb.on("error", () =>
      settle(reject, new HttpError(400, "Could not read the uploaded file."))
    );
    req.on("close", () => {
      if (!req.complete) {
        settle(reject, new HttpError(400, "Upload aborted"));
      }
    });
    req.on("error", () => settle(reject, new HttpError(400, "Upload aborted")));
    req.pipe(bb);
  });
}

function parseMultipartFiles(req, { fileField, maxFiles, maxFileSize }) {
  return new Promise((resolve, reject) => {
    let bb;
    try {
      bb = busboy({
        headers: req.headers,
        limits: {
          fileSize: maxFileSize,
          files: maxFiles,
          fields: 30,
          fieldSize: 16 * 1024,
          parts: maxFiles + 40,
        },
      });
    } catch {
      reject(new HttpError(400, "Invalid multipart request"));
      return;
    }
    const fields = {};
    const files = [];
    let tooLarge = false;
    let tooMany = false;
    let settled = false;
    const settle = (fn, arg) => {
      if (settled) return;
      settled = true;
      fn(arg);
    };
    bb.on("file", (fieldname, file, info) => {
      if (fieldname !== fileField) {
        file.resume();
        return;
      }
      const chunks = [];
      file.on("data", (chunk) => chunks.push(chunk));
      file.on("limit", () => {
        tooLarge = true;
      });
      file.on("end", () => {
        files.push({
          buffer: Buffer.concat(chunks),
          mimeType: info?.mimeType || "",
          fileName: info?.filename || "",
        });
      });
    });
    bb.on("field", (name, value) => {
      fields[name] = value;
    });
    bb.on("filesLimit", () => {
      tooMany = true;
    });
    bb.on("partsLimit", () =>
      settle(reject, new HttpError(400, "Too many fields"))
    );
    bb.on("close", () => {
      if (tooLarge) {
        settle(reject, new HttpError(400, "File too large", "FILE_TOO_LARGE"));
        return;
      }
      if (tooMany) {
        settle(reject, new HttpError(400, "Too many files", "TOO_MANY_FILES"));
        return;
      }
      if (files.length === 0) {
        settle(reject, new HttpError(400, "No file", "NO_FILE"));
        return;
      }
      settle(resolve, { files, fields });
    });
    bb.on("error", () =>
      settle(reject, new HttpError(400, "Could not read the uploaded files."))
    );
    req.on("close", () => {
      if (!req.complete) {
        settle(reject, new HttpError(400, "Upload aborted"));
      }
    });
    req.on("error", () => settle(reject, new HttpError(400, "Upload aborted")));
    req.pipe(bb);
  });
}

// ------------------------------------------------------------
// ✅ parseMultipartAny : équivalent `multer.any()`
// ------------------------------------------------------------
function parseMultipartAny(
  req,
  {
    maxFiles = MAX_POST_FILES,
    maxFileSize = MAX_POST_FILE_SIZE,
    maxFieldSize = 1024 * 1024,
    requireFile = false,
    maxTotalBytes = 0,
  } = {}
) {
  return new Promise((resolve, reject) => {
    let bb;
    try {
      bb = busboy({
        headers: req.headers,
        limits: {
          fileSize: maxFileSize,
          files: maxFiles,
          fields: 20,
          fieldSize: maxFieldSize,
          parts: maxFiles + 40,
        },
      });
    } catch {
      reject(new HttpError(400, "Invalid multipart request"));
      return;
    }
    const fields = {};
    const files = [];
    let tooLarge = false;
    let tooMany = false;
    let settled = false;
    const settle = (fn, arg) => {
      if (settled) return;
      settled = true;
      fn(arg);
    };
    let aborted = false;
    let receivedBytes = 0;
    const liveChunks = [];
    // Plafond réel sur les octets reçus : le Content-Length peut être absent
    // (Transfer-Encoding: chunked) ou mensonger, il ne protège donc pas la mémoire.
    if (maxTotalBytes > 0) {
      req.on("data", (chunk) => {
        if (aborted) return;
        receivedBytes += chunk.length;
        if (receivedBytes > maxTotalBytes) {
          aborted = true;
          settle(reject, tooLargeError("Post media is too large."));
          files.length = 0;
          for (const list of liveChunks) list.length = 0;
          liveChunks.length = 0;
          req.unpipe(bb);
          bb.destroy();
          req.resume();
        }
      });
    }
    bb.on("file", (fieldname, file, info) => {
      const chunks = [];
      liveChunks.push(chunks);
      file.on("error", () => {});
      file.on("data", (chunk) => {
        if (!aborted) chunks.push(chunk);
      });
      file.on("limit", () => {
        tooLarge = true;
      });
      file.on("end", () => {
        if (tooLarge || aborted) return;
        files.push({
          fieldname,
          buffer: Buffer.concat(chunks),
          mimeType: info?.mimeType || "",
          fileName: info?.filename || "",
        });
      });
    });
    bb.on("field", (name, value) => {
      fields[name] = value;
    });
    bb.on("filesLimit", () => {
      tooMany = true;
    });
    bb.on("partsLimit", () =>
      settle(reject, new HttpError(400, "Too many fields", "TOO_MANY_FIELDS"))
    );
    bb.on("close", () => {
      if (tooLarge) {
        settle(reject, new HttpError(400, "File too large", "FILE_TOO_LARGE"));
        return;
      }
      if (tooMany) {
        settle(reject, new HttpError(400, "Too many files", "TOO_MANY_FILES"));
        return;
      }
      if (requireFile && files.length === 0) {
        settle(reject, new HttpError(400, "No file", "NO_FILE"));
        return;
      }
      settle(resolve, { files, fields });
    });
    bb.on("error", () =>
      settle(reject, new HttpError(400, "Could not read the uploaded files."))
    );
    req.on("close", () => {
      if (!req.complete) {
        settle(reject, new HttpError(400, "Upload aborted"));
      }
    });
    req.on("error", () => settle(reject, new HttpError(400, "Upload aborted")));
    req.pipe(bb);
  });
}

// ============================================================
// VALIDATION DU TYPE DE FICHIER (magic bytes)
// ============================================================
const ALLOWED_AVATAR_TYPES = ["image/png", "image/jpeg", "image/webp", "image/gif"];
const AVATAR_EXTENSIONS = {
  "image/png": "png",
  "image/jpeg": "jpg",
  "image/webp": "webp",
  "image/gif": "gif",
};

function sniffImageType(buffer) {
  if (!buffer || buffer.length < 12) return null;
  if (buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47) {
    return "image/png";
  }
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return "image/jpeg";
  }
  if (buffer[0] === 0x47 && buffer[1] === 0x49 && buffer[2] === 0x46 && buffer[3] === 0x38) {
    return "image/gif";
  }
  if (
    buffer.toString("ascii", 0, 4) === "RIFF" &&
    buffer.toString("ascii", 8, 12) === "WEBP"
  ) {
    return "image/webp";
  }
  return null;
}

function sniffVideoType(buffer) {
  if (!buffer || buffer.length < 12) return null;
  if (buffer.toString("ascii", 4, 8) === "ftyp") {
    return buffer.toString("ascii", 8, 12) === "qt  "
      ? "video/quicktime"
      : "video/mp4";
  }
  if (buffer[0] === 0x1a && buffer[1] === 0x45 && buffer[2] === 0xdf && buffer[3] === 0xa3) {
    return "video/webm";
  }
  return null;
}

function extractAvatarStoragePath(filePathOrUrl) {
  const marker = `/storage/v1/object/public/${AVATAR_BUCKET}/`;
  const markerIndex = filePathOrUrl.indexOf(marker);
  if (markerIndex !== -1) {
    const raw = filePathOrUrl.slice(markerIndex + marker.length).split("?")[0];
    try {
      return decodeURIComponent(raw);
    } catch {
      return null;
    }
  }
  if (!filePathOrUrl.startsWith("http")) return filePathOrUrl;
  return null;
}

function isOwnedAvatarPath(storagePath, userId) {
  if (typeof storagePath !== "string") return false;
  if (storagePath.includes("..")) return false;
  if (storagePath.startsWith("/")) return false;
  return storagePath.startsWith(`${userId}/`);
}

// ============================================================
// LIMITE DE CONCURRENCE DES UPLOADS
// ============================================================
const MAX_VIDEO_UPLOADS = Math.max(1, Number(env("MAX_VIDEO_UPLOADS") || 2));
const MAX_VIDEO_QUEUE = 10;
const VIDEO_QUEUE_TIMEOUT_MS = 60_000;
let activeVideoUploads = 0;
const videoUploadWaiters = [];

const busyError = () =>
  new HttpError(
    503,
    "Server is busy processing uploads. Try again shortly.",
    "UPLOAD_QUEUE_FULL"
  );

function acquireVideoSlot() {
  if (activeVideoUploads < MAX_VIDEO_UPLOADS) {
    activeVideoUploads++;
    return Promise.resolve();
  }
  if (videoUploadWaiters.length >= MAX_VIDEO_QUEUE) {
    return Promise.reject(busyError());
  }
  return new Promise((resolve, reject) => {
    const waiter = {
      resolve: () => {
        clearTimeout(waiter.timer);
        resolve();
      },
    };
    waiter.timer = setTimeout(() => {
      const index = videoUploadWaiters.indexOf(waiter);
      if (index !== -1) videoUploadWaiters.splice(index, 1);
      reject(busyError());
    }, VIDEO_QUEUE_TIMEOUT_MS);
    videoUploadWaiters.push(waiter);
  });
}

function releaseVideoSlot() {
  const next = videoUploadWaiters.shift();
  if (next) {
    next.resolve();
  } else {
    activeVideoUploads = Math.max(0, activeVideoUploads - 1);
  }
}

// ============================================================
// AUTHENTIFICATION (avec cache court)
// ============================================================
const AUTH_CACHE_TTL_MS = 20_000;
const AUTH_CACHE_MAX = 2_000;
const authCache = new Map();

function authCacheGet(token) {
  const key = sha256(token);
  const entry = authCache.get(key);
  if (!entry) return null;
  if (entry.expires <= Date.now()) {
    authCache.delete(key);
    return null;
  }
  return entry.user;
}

function authCacheSet(token, user) {
  if (authCache.size >= AUTH_CACHE_MAX) {
    authCache.delete(authCache.keys().next().value);
  }
  authCache.set(sha256(token), {
    user,
    expires: Date.now() + AUTH_CACHE_TTL_MS,
  });
}

function authCacheInvalidateUser(userId) {
  for (const [key, entry] of authCache) {
    if (entry.user?.id === userId) authCache.delete(key);
  }
}
setInterval(() => {
  const now = Date.now();
  for (const [key, entry] of authCache) {
    if (entry.expires <= now) authCache.delete(key);
  }
}, 60_000).unref?.();

async function getAuthenticatedUser(req) {
  const authorization = req.headers.authorization;
  if (!authorization) {
    return {
      user: null,
      token: null,
      error: "Missing Authorization header",
      code: "NO_TOKEN",
    };
  }
  const token = authorization.replace(/^Bearer\s+/i, "").trim();
  if (!token || token.length > 4096) {
    return {
      user: null,
      token: null,
      error: "Missing access token",
      code: "NO_TOKEN",
    };
  }
  const cached = authCacheGet(token);
  if (cached) return { user: cached, token, error: null, code: null };
  const {
    data: { user },
    error,
  } = await supabase.auth.getUser(token);
  if (error || !user) {
    const isExpired = Boolean(error?.message?.toLowerCase().includes("expired"));
    return {
      user: null,
      token: null,
      error: isExpired ? "Session expired" : "Invalid or expired session",
      code: isExpired ? "TOKEN_EXPIRED" : "INVALID_TOKEN",
    };
  }
  authCacheSet(token, user);
  return { user, token, error: null, code: null };
}

async function adminUpdateUser(userId, attributes) {
  const result = await supabaseAdmin.auth.admin.updateUserById(userId, attributes);
  authCacheInvalidateUser(userId);
  return result;
}

// ============================================================
// JETON DE RÉCUPÉRATION
// ============================================================
function decodeJwtPayload(token) {
  try {
    const parts = String(token).split(".");
    if (parts.length !== 3) return null;
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    return payload && typeof payload === "object" ? payload : null;
  } catch {
    return null;
  }
}

function isRecoverySessionToken(token) {
  const payload = decodeJwtPayload(token);
  if (!payload) return false;
  const amr = Array.isArray(payload.amr) ? payload.amr : [];
  const viaRecovery = amr.some(
    (entry) => entry?.method === "recovery" || entry?.method === "otp"
  );
  if (!viaRecovery) return false;
  const issuedAt = Number(payload.iat);
  if (!Number.isFinite(issuedAt)) return false;
  return Date.now() / 1000 - issuedAt <= RECOVERY_TOKEN_MAX_AGE_SEC;
}

// ============================================================
// MFA — AAL & FACTEURS (helpers)
// ============================================================
function isTotp(f) {
  return f?.factor_type === "totp" || f?.type === "totp";
}
function getTokenAal(token) {
  if (!token) return null;
  const payload = decodeJwtPayload(token);
  return typeof payload?.aal === "string" ? payload.aal : null;
}
function getTokenSessionId(token) {
  if (!token) return null;
  const sessionId = decodeJwtPayload(token)?.session_id;
  return typeof sessionId === "string" &&
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(sessionId)
    ? sessionId
    : null;
}
function userHasVerifiedMfa(user) {
  const factors = Array.isArray(user?.factors) ? user.factors : [];
  return factors.some((f) => f?.status === "verified" && isTotp(f));
}
function verifiedFactorsOf(user) {
  const factors = Array.isArray(user?.factors) ? user.factors : [];
  return factors.filter((f) => f?.status === "verified");
}

// ------------------------------------------------------------
// Fallback mémoire si la table `mfa_verified_sessions` n'existe pas encore
// ------------------------------------------------------------
const mfaVerifiedMemory = new Map();
const MFA_MEMORY_MAX = 10_000;

// Valeur stockée : date de vérification (ms). Le step-up (TTL court) et la porte
// globale (fenêtre longue) en dérivent chacun leur propre échéance.
function readVerifiedMfaSessionMemory(userId, sessionId, windowMs) {
  const key = `${userId}:${sessionId}`;
  const verifiedAt = mfaVerifiedMemory.get(key);
  if (!verifiedAt) return false;
  if (verifiedAt + MFA_GATE_WINDOW_MS <= Date.now()) {
    mfaVerifiedMemory.delete(key);
    return false;
  }
  return verifiedAt + windowMs > Date.now();
}

function writeVerifiedMfaSessionMemory(userId, sessionId) {
  if (mfaVerifiedMemory.size >= MFA_MEMORY_MAX) {
    mfaVerifiedMemory.delete(mfaVerifiedMemory.keys().next().value);
  }
  mfaVerifiedMemory.set(`${userId}:${sessionId}`, Date.now());
}
setInterval(() => {
  const now = Date.now();
  for (const [key, verifiedAt] of mfaVerifiedMemory) {
    if (verifiedAt + MFA_GATE_WINDOW_MS <= now) mfaVerifiedMemory.delete(key);
  }
}, 60_000).unref?.();

const MFA_STEP_UP_TTL_MS = MFA_VERIFIED_SESSION_TTL_MINUTES * 60_000;

/**
 * Cherche une vérification MFA (passkey / code de secours) pour cette session.
 *  - mode "step-up" : vérifiée il y a moins de MFA_VERIFIED_SESSION_TTL_MINUTES
 *    (opérations sensibles, statut « requires_challenge ») ;
 *  - mode "gate"    : vérifiée il y a moins de MFA_GATE_WINDOW_HOURS
 *    (autorise l'usage normal de l'API).
 */
async function findVerifiedMfaSession(userId, sessionId, windowMs) {
  if (!sessionId) return false;
  const nowMs = Date.now();
  const gateCutoff = new Date(nowMs - MFA_GATE_WINDOW_MS).toISOString();
  const { error: purgeError } = await supabaseAdmin
    .from("mfa_verified_sessions")
    .delete()
    .eq("user_id", userId)
    .lte("verified_at", gateCutoff);
  if (purgeError) {
    if (isSchemaCacheMissingError(purgeError)) {
      return readVerifiedMfaSessionMemory(userId, sessionId, windowMs);
    }
    throw dbError("mfa_verified_sessions.purge", purgeError);
  }
  const { data, error } = await supabaseAdmin
    .from("mfa_verified_sessions")
    .select("session_id")
    .eq("user_id", userId)
    .eq("session_id", sessionId)
    .gt("verified_at", new Date(nowMs - windowMs).toISOString())
    .maybeSingle();
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      return readVerifiedMfaSessionMemory(userId, sessionId, windowMs);
    }
    throw dbError("mfa_verified_sessions.lookup", error);
  }
  return Boolean(data);
}

function hasVerifiedMfaSession(userId, sessionId) {
  return findVerifiedMfaSession(userId, sessionId, MFA_STEP_UP_TTL_MS);
}

function hasMfaGateSession(userId, sessionId) {
  return findVerifiedMfaSession(userId, sessionId, MFA_GATE_WINDOW_MS);
}

/** true si la session courante doit encore passer le défi MFA pour utiliser l'API. */
async function mfaGatePending(user, token) {
  if (!userHasVerifiedMfa(user)) return false;
  if (getTokenAal(token) === "aal2") return false;
  return !(await hasMfaGateSession(user.id, getTokenSessionId(token)));
}

async function recordVerifiedMfaSession(userId, sessionId, method) {
  const now = new Date();
  const expiresAt = new Date(
    now.getTime() + MFA_VERIFIED_SESSION_TTL_MINUTES * 60_000
  );
  const { error } = await supabaseAdmin.from("mfa_verified_sessions").upsert(
    {
      user_id: userId,
      session_id: sessionId,
      method,
      verified_at: now.toISOString(),
      expires_at: expiresAt.toISOString(),
    },
    { onConflict: "user_id,session_id" }
  );
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      writeVerifiedMfaSessionMemory(userId, sessionId);
      return;
    }
    throw dbError("mfa_verified_sessions.upsert", error);
  }
}

async function requireAal2(user, token) {
  if (!userHasVerifiedMfa(user)) return;
  if (getTokenAal(token) === "aal2") return;
  if (await hasVerifiedMfaSession(user.id, getTokenSessionId(token))) return;
  throw new HttpError(
    403,
    "Two-factor verification required. Complete the MFA challenge, then try again.",
    "MFA_REQUIRED"
  );
}

const RECOVERY_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

function recoveryCodeHash(code) {
  if (!RECOVERY_CODE_PEPPER || Buffer.byteLength(RECOVERY_CODE_PEPPER) < 32) {
    throw new HttpError(
      503,
      "Recovery codes are temporarily unavailable",
      "RECOVERY_CODES_UNAVAILABLE"
    );
  }
  return crypto
    .createHmac("sha256", RECOVERY_CODE_PEPPER)
    .update(code)
    .digest("hex");
}

function generateRecoveryCode() {
  const bytes = crypto.randomBytes(10);
  const raw = Array.from(bytes, (byte) => RECOVERY_CODE_ALPHABET[byte & 31]).join("");
  return `${raw.slice(0, 5)}-${raw.slice(5)}`;
}

async function getLatestRecoveryCodeBatch(userId) {
  const { data, error } = await supabaseAdmin
    .from("mfa_recovery_codes")
    .select("batch_id,created_at")
    .eq("user_id", userId)
    .order("created_at", { ascending: false })
    .limit(1)
    .maybeSingle();
  if (error) throw dbError("mfa_recovery_codes.latest_batch", error);
  return data;
}

async function getRemainingRecoveryCodeCount(userId, batchId) {
  const { count, error } = await supabaseAdmin
    .from("mfa_recovery_codes")
    .select("id", { count: "exact", head: true })
    .eq("user_id", userId)
    .eq("batch_id", batchId)
    .is("used_at", null);
  if (error) throw dbError("mfa_recovery_codes.remaining_count", error);
  if (!Number.isSafeInteger(count)) {
    throw dbError("mfa_recovery_codes.remaining_count", new Error("Invalid row count"));
  }
  return count;
}

async function replaceRecoveryCodeBatch(userId, batchId, hashes) {
  const { error } = await supabaseAdmin.rpc("mfa_recovery_replace_codes", {
    p_user_id: userId,
    p_batch_id: batchId,
    p_code_hashes: hashes,
  });
  if (error) throw dbError("mfa_recovery_replace_codes", error);
}

function sendSecurityEmail(userId, type, meta = {}) {
  if (!userId || typeof type !== "string" || !type) {
    throw new Error("Invalid security email event");
  }
  void meta;
  console.warn(`[security-email] not sent: provider not configured (${type})`);
  return false;
}

const WEBAUTHN_ALLOWED_TRANSPORTS = new Set([
  "ble",
  "hybrid",
  "internal",
  "nfc",
  "smart-card",
  "usb",
]);

function validateWebAuthnResponse(response) {
  if (
    !response ||
    typeof response !== "object" ||
    Array.isArray(response) ||
    typeof response.id !== "string" ||
    response.id.length < 1 ||
    response.id.length > 2048 ||
    typeof response.rawId !== "string" ||
    response.rawId.length < 1 ||
    response.rawId.length > 2048 ||
    response.id !== response.rawId ||
    response.type !== "public-key" ||
    !response.response ||
    typeof response.response !== "object" ||
    Array.isArray(response.response)
  ) {
    throw new HttpError(400, "Invalid WebAuthn response", "INVALID_WEBAUTHN_RESPONSE");
  }
  if (Buffer.byteLength(JSON.stringify(response)) > 64 * 1024) {
    throw new HttpError(400, "Invalid WebAuthn response", "INVALID_WEBAUTHN_RESPONSE");
  }
}

function normalizedWebAuthnTransports(transports) {
  if (!Array.isArray(transports)) return [];
  return transports.filter(
    (transport) =>
      typeof transport === "string" && WEBAUTHN_ALLOWED_TRANSPORTS.has(transport)
  );
}

function requireTotpForPasskey(user) {
  if (!userHasVerifiedMfa(user)) {
    throw new HttpError(400, "Enable an authenticator before using passkeys", "MFA_NOT_ENABLED");
  }
}

async function createWebAuthnChallenge(userId, sessionId, purpose, challenge) {
  const { error } = await supabaseAdmin.rpc("webauthn_create_challenge", {
    p_user_id: userId,
    p_session_id: sessionId,
    p_purpose: purpose,
    p_challenge: challenge,
  });
  if (error) throw dbError("webauthn_create_challenge", error);
}

async function consumeWebAuthnChallenge(userId, sessionId, purpose) {
  const { data, error } = await supabaseAdmin.rpc("webauthn_consume_challenge", {
    p_user_id: userId,
    p_session_id: sessionId,
    p_purpose: purpose,
  });
  if (error) throw dbError("webauthn_consume_challenge", error);
  if (!Array.isArray(data) || typeof data[0]?.challenge !== "string") {
    throw new HttpError(400, "WebAuthn challenge is invalid or expired", "INVALID_WEBAUTHN_CHALLENGE");
  }
  return data[0].challenge;
}

async function getWebAuthnCredentials(userId) {
  const { data, error } = await supabaseAdmin
    .from("webauthn_credentials")
    .select("id,credential_id,transports,name,created_at,last_used_at")
    .eq("user_id", userId)
    .order("created_at", { ascending: true });
  if (error) throw dbError("webauthn_credentials.list", error);
  if (!Array.isArray(data)) {
    throw dbError("webauthn_credentials.list", new Error("Invalid row list"));
  }
  return data;
}

// ============================================================
// MFA — DETECTION PASSWORD VS OAUTH
// ============================================================
function userHasPassword(user) {
  const identities = Array.isArray(user?.identities) ? user.identities : [];
  if (identities.length === 0) return true;
  return identities.some((i) => i?.provider === "email");
}

function userPrimaryProvider(user) {
  const identities = Array.isArray(user?.identities) ? user.identities : [];
  const external = identities.find((i) => i?.provider && i.provider !== "email");
  return external?.provider || "email";
}

// ============================================================
// MFA — PROXY SUPABASE AUTH
// ============================================================
async function supabaseAuthRequest(pathname, { method = "GET", token, json } = {}) {
  const headers = {
    apikey: SUPABASE_ANON_KEY,
    Authorization: `Bearer ${token}`,
    "X-Client-Info": "stone-server/1.0",
  };
  let body;
  if (json) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(json);
  }
  let result;
  try {
    result = await fetchJson(
      `${SUPABASE_AUTH_BASE}${pathname}`,
      { method, headers, body },
      20_000
    );
  } catch (error) {
    throw upstreamError("Supabase Auth", error);
  }
  const { response, data } = result;
  if (!response.ok) {
    const msg =
      data?.msg ||
      data?.message ||
      data?.error_description ||
      (typeof data?.error === "string" ? data.error : null) ||
      `Supabase Auth error (HTTP ${response.status})`;
    throw new HttpError(
      response.status === 429 ? 429 : response.status >= 500 ? 502 : 400,
      msg,
      data?.error_code || data?.code || "SUPABASE_AUTH_ERROR"
    );
  }
  return data;
}

function toPublicFactor(f) {
  return {
    id: f.id,
    friendlyName: f.friendly_name || f.friendlyName || null,
    friendly_name: f.friendly_name || f.friendlyName || null,
    factorType: f.type || f.factor_type || "totp",
    status: f.status || "unverified",
    createdAt: f.created_at || f.createdAt || null,
    created_at: f.created_at || f.createdAt || null,
  };
}

async function verifyMfaCode(factorId, code, token) {
  const challenge = await supabaseAuthRequest(
    `/factors/${encodeURIComponent(factorId)}/challenge`,
    { method: "POST", token, json: {} }
  );
  const challengeId = challenge?.id;
  if (!challengeId) {
    throw new HttpError(
      502,
      "Supabase did not return a challenge",
      "MFA_NO_CHALLENGE"
    );
  }
  const verify = await supabaseAuthRequest(
    `/factors/${encodeURIComponent(factorId)}/verify`,
    {
      method: "POST",
      token,
      json: { challenge_id: challengeId, code },
    }
  );
  if (!verify?.access_token || !verify?.refresh_token) {
    throw new HttpError(
      502,
      "Supabase did not return a session",
      "MFA_NO_SESSION"
    );
  }
  const aal = getTokenAal(verify.access_token);
  if (aal !== "aal2") {
    console.warn(`[mfa] verify returned aal=${aal} instead of aal2`);
  }
  return verify;
}

async function verifyMfaCodeWithAttempts(factorId, code, token, attemptKey) {
  try {
    const session = await verifyMfaCode(factorId, code, token);
    await resetAuthAttemptFailures(attemptKey);
    return session;
  } catch (error) {
    if (!(error instanceof HttpError) || error.status !== 400) throw error;
    await recordAuthAttemptFailure(attemptKey);
    throw new HttpError(400, "Invalid authenticator code", "INVALID_MFA_CODE");
  }
}

// ============================================================
// NORMALISATION UTILISATEUR
// ============================================================
function resolveAvatar(metadata) {
  if (typeof metadata.custom_avatar_url === "string") {
    return metadata.custom_avatar_url;
  }
  return metadata.avatar_url || metadata.avatarUrl || metadata.picture || "";
}

function formatUser(user) {
  if (!user) return null;
  const metadata = user.user_metadata || {};
  const hasPassword = userHasPassword(user);
  const provider = userPrimaryProvider(user);
  const fullName = metadata.full_name || metadata.name || "";
  const [guessedFirst, ...guessedRest] = fullName.split(" ").filter(Boolean);
  return {
    id: user.id,
    email: user.email || "",
    first_name:
      metadata.first_name ||
      metadata.firstName ||
      metadata.given_name ||
      guessedFirst ||
      "",
    last_name:
      metadata.last_name ||
      metadata.lastName ||
      metadata.family_name ||
      guessedRest.join(" ") ||
      "",
    avatar_url: resolveAvatar(metadata),
    bio: metadata.bio || "",
    email_confirmed_at: user.email_confirmed_at || null,
    created_at: user.created_at || null,
    subscription: user.app_metadata?.subscription || null,
    mfa_enabled: userHasVerifiedMfa(user),
    hasPassword,
    provider,
  };
}

const sessionPayload = (session) =>
  session
    ? {
        access_token: session.access_token,
        refresh_token: session.refresh_token,
      }
    : null;

// ============================================================
// APP_METADATA
// ============================================================
async function getAppMetadata(userId) {
  const { data, error } = await supabaseAdmin.auth.admin.getUserById(userId);
  if (error) {
    if (error.status === 404 || /not found/i.test(error.message || "")) {
      throw new HttpError(404, "User not found", "USER_NOT_FOUND");
    }
    throw dbError("auth.admin.getUserById", error);
  }
  if (!data?.user) {
    throw new HttpError(404, "User not found", "USER_NOT_FOUND");
  }
  return data.user.app_metadata || {};
}

function updateAppMetadata(userId, mutate) {
  return runSerial(`app-metadata:${userId}`, async () => {
    const current = await getAppMetadata(userId);
    const next = mutate(current);
    if (next === null || next === undefined) return current;
    const { error } = await adminUpdateUser(userId, { app_metadata: next });
    if (error) throw dbError("auth.admin.updateUserById(app_metadata)", error);
    return next;
  });
}

// ============================================================
// STRIPE — HELPERS
// ============================================================
function requireStripe() {
  if (!stripe) throw new HttpError(500, "Stripe is not configured");
}
const isStripeMissing = (error) => error?.code === "resource_missing";

async function getStripeCustomerId(user, { create = false } = {}) {
  const trusted = user.app_metadata?.stripe_customer_id;
  if (trusted) return trusted;
  const legacy = user.user_metadata?.stripe_customer_id;
  if (legacy) {
    try {
      const customer = await stripe.customers.retrieve(legacy);
      if (
        customer &&
        !customer.deleted &&
        customer.metadata?.supabase_user_id === user.id
      ) {
        try {
          await updateAppMetadata(user.id, (current) => ({
            ...current,
            stripe_customer_id: legacy,
          }));
        } catch (saveError) {
          console.error(
            "Legacy Stripe customer migration not saved:",
            saveError.message
          );
        }
        return legacy;
      }
    } catch (error) {
      console.warn("Legacy Stripe customer check failed:", error.message);
    }
  }
  if (!create) return null;
  return withLock(`stripe-customer:${user.id}`, async () => {
    const fresh = await getAppMetadata(user.id);
    if (fresh.stripe_customer_id) return fresh.stripe_customer_id;
    let customerId = null;
    try {
      const found = await stripe.customers.search({
        query: `metadata['supabase_user_id']:'${user.id}'`,
        limit: 1,
      });
      customerId = found.data[0]?.id || null;
    } catch (searchError) {
      console.warn("Stripe customer search failed:", searchError.message);
    }
    if (!customerId) {
      const customer = await stripe.customers.create({
        email: user.email,
        metadata: { supabase_user_id: user.id },
      });
      customerId = customer.id;
    }
    try {
      await updateAppMetadata(user.id, (current) => ({
        ...current,
        stripe_customer_id: customerId,
      }));
    } catch (saveError) {
      console.error(
        `Stripe customer ${customerId} exists but could not be saved for user ${user.id}:`,
        saveError.message
      );
      throw saveError;
    }
    return customerId;
  });
}

async function resolveUserIdFromCustomer(customerId) {
  if (!customerId) return null;
  const id = typeof customerId === "string" ? customerId : customerId.id;
  try {
    const customer = await stripe.customers.retrieve(id);
    if (customer && !customer.deleted) {
      return customer.metadata?.supabase_user_id || null;
    }
    return null;
  } catch (error) {
    if (isStripeMissing(error)) return null;
    throw error;
  }
}

function subscriptionSnapshot(subscription) {
  const price = subscription.items?.data?.[0]?.price;
  return {
    id: subscription.id,
    status: subscription.status,
    price_id: price?.id || null,
    product_id: price?.product || null,
    ...planDetails(price?.id, subscription.metadata?.plan),
    current_period_end: subscription.current_period_end,
    cancel_at_period_end: subscription.cancel_at_period_end,
    customer_id:
      typeof subscription.customer === "string"
        ? subscription.customer
        : subscription.customer?.id || null,
  };
}

// Connection entitlements are checked on the server as well as in the UI.
// Existing accounts may always reconnect; only adding a new account consumes a slot.
const CHANNEL_ACCOUNT_TABLES = {
  tiktok: "tiktok_accounts",
  pinterest: "pinterest_accounts",
  youtube: "youtube_accounts",
  instagram: "instagram_accounts",
  threads: "threads_accounts",
  facebook: "social_accounts",
  linkedin: "social_accounts",
  x: "social_accounts",
  bluesky: "social_accounts",
  mastodon: "social_accounts",
};

async function assertChannelConnectionAllowed(user, provider) {
  const targetTable = CHANNEL_ACCOUNT_TABLES[provider];
  if (!targetTable) return;

  // Read trusted app_metadata from Auth instead of relying on a potentially stale JWT.
  const metadata = await getAppMetadata(user.id);
  const subscription = metadata.subscription || {};
  const isActive = ["active", "trialing"].includes(String(subscription.status || ""));
  const planKey = isActive
    ? planDetails(
        subscription.price_id,
        subscription.plan_key || subscription.plan
      ).plan
    : null;
  const maxChannels =
    planKey === "pro" || planKey === "enterprise"
      ? Object.keys(CHANNEL_ACCOUNT_TABLES).length
      : 3;

  const results = await Promise.all(
    Object.entries(CHANNEL_ACCOUNT_TABLES).map(async ([key, table]) => {
      let query = supabaseAdmin
        .from(table)
        .select("user_id", { count: "exact", head: true })
        .eq("user_id", user.id);
      if (table === "social_accounts") query = query.eq("provider", key);
      const { count, error } = await query;
      if (error) throw dbError(`${table} channel entitlement check`, error);
      return { key, count: Number(count || 0) };
    })
  );

  const currentCount = results.reduce((total, item) => total + item.count, 0);
  const targetCount = results.find((item) => item.key === provider)?.count || 0;
  if (targetCount > 0) return;

  if (currentCount >= maxChannels) {
    const planName = planKey ? PLAN_NAMES[planKey] : "Free";
    throw new HttpError(
      403,
      `Your ${planName} plan allows up to ${maxChannels} connected channels. Upgrade your plan to connect more.`,
      "CHANNEL_LIMIT_REACHED"
    );
  }
}

const TERMINAL_SUBSCRIPTION_STATUSES = new Set([
  "canceled",
  "incomplete_expired",
]);

async function syncSubscriptionToUser(
  userId,
  subscription,
  { eventCreated = 0, overrides = {} } = {}
) {
  const snapshot = { ...subscriptionSnapshot(subscription), ...overrides };
  let written = false;
  await updateAppMetadata(userId, (current) => {
    const lastEventAt = Number(current.subscription_event_at || 0);
    if (eventCreated && eventCreated < lastEventAt) return null;
    const stored = current.subscription;
    if (
      stored?.id &&
      stored.id !== snapshot.id &&
      !TERMINAL_SUBSCRIPTION_STATUSES.has(stored.status) &&
      TERMINAL_SUBSCRIPTION_STATUSES.has(snapshot.status)
    ) {
      return null;
    }
    written = true;
    return {
      ...current,
      subscription: snapshot,
      subscription_event_at: Math.max(lastEventAt, eventCreated || 0),
    };
  });
  return written;
}

async function retrieveSubscription(subscriptionId, fallback) {
  try {
    return await stripe.subscriptions.retrieve(subscriptionId);
  } catch (error) {
    if (isStripeMissing(error) && fallback) return fallback;
    throw error;
  }
}

const idOf = (value) =>
  typeof value === "string" ? value : value?.id || null;

// Stripe API versions from 2025-03-31 (Basil) moved the subscription
// reference on Invoice from invoice.subscription to invoice.parent.
// Keep the legacy fallback so older webhook destinations still work.
function subscriptionIdFromInvoice(invoice) {
  const parentSubscription =
    invoice?.parent?.type === "subscription_details"
      ? invoice.parent.subscription_details?.subscription
      : invoice?.parent?.subscription_details?.subscription;
  return idOf(parentSubscription) || idOf(invoice?.subscription);
}

async function processStripeEvent(event) {
  const eventCreated = Number(event.created) || 0;
  try {
    switch (event.type) {
      case "checkout.session.completed": {
        const session = event.data.object;
        const subscriptionId = idOf(session.subscription);
        if (session.mode !== "subscription" || !subscriptionId) break;
        const userId =
          session.client_reference_id ||
          (await resolveUserIdFromCustomer(session.customer));
        if (userId) {
          const subscription = await retrieveSubscription(subscriptionId);
          await syncSubscriptionToUser(userId, subscription, { eventCreated });
        }
        break;
      }
      case "customer.subscription.created":
      case "customer.subscription.updated":
      case "customer.subscription.deleted": {
        const payload = event.data.object;
        const userId = await resolveUserIdFromCustomer(payload.customer);
        if (userId) {
          const subscription = await retrieveSubscription(payload.id, payload);
          await syncSubscriptionToUser(userId, subscription, { eventCreated });
        }
        break;
      }
      case "invoice.payment_failed": {
        const invoice = event.data.object;
        const subscriptionId = subscriptionIdFromInvoice(invoice);
        if (!subscriptionId) break;
        const userId = await resolveUserIdFromCustomer(invoice.customer);
        if (!userId) break;
        const [freshInvoice, subscription] = await Promise.all([
          stripe.invoices.retrieve(invoice.id),
          stripe.subscriptions.retrieve(subscriptionId),
        ]);
        const stillUnpaid = freshInvoice.status === "open";
        const liveStatus = subscription.status;
        await syncSubscriptionToUser(userId, subscription, {
          eventCreated,
          overrides:
            stillUnpaid && (liveStatus === "active" || liveStatus === "trialing")
              ? { status: "past_due" }
              : {},
        });
        break;
      }
      case "invoice.paid":
      case "invoice.payment_succeeded": {
        const invoice = event.data.object;
        const subscriptionId = subscriptionIdFromInvoice(invoice);
        if (!subscriptionId) break;
        const userId = await resolveUserIdFromCustomer(invoice.customer);
        if (!userId) break;
        const subscription = await retrieveSubscription(subscriptionId);
        await syncSubscriptionToUser(userId, subscription, { eventCreated });
        break;
      }
      default:
        break;
    }
  } catch (error) {
    if (error instanceof HttpError && error.code === "USER_NOT_FOUND") {
      console.warn(
        `[stripe:webhook] ${event.id} (${event.type}) ignoré : utilisateur introuvable`
      );
      return;
    }
    throw error;
  }
}

// ============================================================
// STATE OAUTH SIGNÉ
// ============================================================
function hmac(value) {
  return crypto
    .createHmac("sha256", OAUTH_STATE_SECRET)
    .update(value)
    .digest("hex");
}

function createOAuthState(provider, userId) {
  const context = workspaceRequestContext.getStore();
  const workspaceId = context?.userId === userId ? context.workspaceId || "" : "";
  const payload = [
    provider,
    userId,
    Date.now() + 10 * 60 * 1000,
    crypto.randomBytes(8).toString("hex"),
    workspaceId,
  ].join(".");
  return Buffer.from(payload + "." + hmac(payload)).toString("base64url");
}

function checkOAuthState(provider, state, userId) {
  if (!state) return "missing_state";
  try {
    const decoded = Buffer.from(String(state), "base64url").toString("utf-8");
    const lastDot = decoded.lastIndexOf(".");
    if (lastDot === -1) return "malformed_state";
    const payload = decoded.slice(0, lastDot);
    const signature = decoded.slice(lastDot + 1);
    const a = Buffer.from(signature);
    const b = Buffer.from(hmac(payload));
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return "bad_signature";
    }
    const [stateProvider, stateUserId, expiresAt, _nonce, workspaceId] = payload.split(".");
    if (stateProvider !== provider) return "wrong_provider";
    if (stateUserId !== userId) return "wrong_user";
    if (!(Number(expiresAt) > Date.now())) return "expired";
    const context = workspaceRequestContext.getStore();
    if (context) {
      if (context.userId && context.userId !== userId) return "wrong_user";
      if (context.workspaceId && workspaceId && context.workspaceId !== workspaceId) return "workspace_mismatch";
      context.userId = userId;
      context.workspaceId = workspaceId || context.workspaceId || null;
    }
    return null;
  } catch {
    return "malformed_state";
  }
}

// ------------------------------------------------------------
// Variante de checkOAuthState qui ne compare PAS au userId fourni :
// elle EXTRAIT le userId du state, pour les callbacks OAuth qui
// arrivent directement dans le navigateur (redirect, sans Bearer).
// ------------------------------------------------------------
function extractOAuthState(provider, state) {
  if (!state || typeof state !== "string") return { error: "missing_state" };
  if (state.length > 2048) return { error: "state_too_long" };
  try {
    const decoded = Buffer.from(state, "base64url").toString("utf-8");
    const lastDot = decoded.lastIndexOf(".");
    if (lastDot === -1) return { error: "malformed_state" };
    const payload = decoded.slice(0, lastDot);
    const signature = decoded.slice(lastDot + 1);
    const a = Buffer.from(signature);
    const b = Buffer.from(hmac(payload));
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return { error: "bad_signature" };
    }
    const [stateProvider, stateUserId, expiresAt, _nonce, workspaceId] = payload.split(".");
    if (stateProvider !== provider) return { error: "wrong_provider" };
    if (!(Number(expiresAt) > Date.now())) return { error: "expired" };
    if (!stateUserId) return { error: "missing_user" };
    const context = workspaceRequestContext.getStore();
    if (context) {
      context.userId = stateUserId;
      context.workspaceId = workspaceId || null;
    }
    return { userId: stateUserId, workspaceId: workspaceId || null };
  } catch {
    return { error: "malformed_state" };
  }
}

function assertValidOAuthCallback(provider, body, userId) {
  const code = String(body.code || "");
  let reason = null;
  if (!code) reason = "missing_code";
  else if (code.length > 2048) reason = "code_too_long";
  else reason = checkOAuthState(provider, body.state, userId);
  if (reason) {
    console.warn(`[oauth:${provider}] callback rejeté (${reason})`);
    throw new HttpError(400, "Invalid or expired state", "OAUTH_STATE_INVALID");
  }
  return code;
}

// ============================================================
// TOKENS OAUTH — LECTURE / ÉCRITURE
// ============================================================
async function workspaceIdForUser(userId) {
  const context = workspaceRequestContext.getStore();
  if (context?.userId === userId && context.workspaceId) return context.workspaceId;
  return personalWorkspaceId(userId);
}

async function selectTokenRow(table, userId) {
  const workspaceId = await workspaceIdForUser(userId);
  const { data, error } = await supabaseAdmin
    .from(table)
    .select("*")
    .eq("workspace_id", workspaceId)
    .maybeSingle();
  if (error) throw dbError(table + " select", error);
  return decryptTokenRow(data);
}

function isTokenFresh(account) {
  return Boolean(
    account?.access_token &&
    new Date(account.access_expires_at).getTime() > Date.now() + 60_000
  );
}

const isPast = (value) => new Date(value).getTime() <= Date.now();

async function updateTokensIfUnchanged(table, userId, account, row) {
  const workspaceId = account.workspace_id || await workspaceIdForUser(userId);
  let query = supabaseAdmin.from(table).update(row).eq("workspace_id", workspaceId);
  query = account.updated_at
    ? query.eq("updated_at", account.updated_at)
    : query.is("updated_at", null);
  const { data, error } = await query.select("user_id");
  if (error) throw dbError(table + " update", error);
  return Array.isArray(data) && data.length > 0;
}

const iso = (ms) => new Date(ms).toISOString();

// ============================================================
// TIKTOK — APPEL API
// ============================================================
const TIKTOK_FRIENDLY_ERRORS = {
  unaudited_client_can_only_post_to_private_accounts:
    "Mode sandbox : TikTok n'accepte que des posts privés (SELF_ONLY) tant que l'app n'est pas auditée.",
  url_ownership_unverified:
    "TikTok could not verify the media URL prefix. Check PUBLIC_API_URL.",
  spam_risk_too_many_posts: "TikTok daily posting limit reached.",
  spam_risk_user_banned_from_posting: "This TikTok account cannot post right now.",
  reached_active_user_cap: "TikTok daily user cap reached for this app.",
  app_version_check_failed:
    "Please update your TikTok app to the latest version to use this feature.",
  access_denied:
    "Connection refused by TikTok. In sandbox mode, add the TikTok account as a Sandbox tester.",
};

async function tiktokApi(pathname, { method = "POST", token, json, form } = {}) {
  const headers = {};
  let body;
  if (token) headers.Authorization = `Bearer ${token}`;
  if (form) {
    headers["Content-Type"] = "application/x-www-form-urlencoded";
    body = new URLSearchParams(form).toString();
  } else if (json) {
    headers["Content-Type"] = "application/json; charset=UTF-8";
    body = JSON.stringify(json);
  }
  let result;
  try {
    result = await fetchJson(`${TIKTOK_API}${pathname}`, { method, headers, body }, 20_000);
  } catch (error) {
    throw upstreamError("TikTok", error);
  }
  const { response, data } = result;
  if (typeof data.error === "string") {
    throw new HttpError(400, data.error_description || data.error, data.error);
  }
  if (data.error?.code && data.error.code !== "ok") {
    throw new HttpError(
      400,
      TIKTOK_FRIENDLY_ERRORS[data.error.code] || data.error.message || data.error.code,
      data.error.code
    );
  }
  if (!response.ok) {
    throw new HttpError(upstreamStatus(response.status), `TikTok error (HTTP ${response.status})`, "TIKTOK_UPSTREAM");
  }
  return data;
}

// ============================================================
// TIKTOK — TOKENS
// ============================================================
const TIKTOK_PROFILE_REFRESH_MS = 30 * 60 * 1000;
const TIKTOK_PROFILE_MIN_INTERVAL_MS = 10 * 1000;
const TIKTOK_PROFILE_TRANSIENT_RETRY_MS = 30 * 1000;
const TIKTOK_PROFILE_DEAD_RETRY_MS = 5 * 60 * 1000;
const tiktokProfileRefreshedAt = new Map();
const tiktokProfileRetryAt = new Map();

function clearTikTokProfileThrottle(userId) {
  tiktokProfileRefreshedAt.delete(userId);
  tiktokProfileRetryAt.delete(userId);
}

function buildTikTokTokenRow(t) {
  const now = Date.now();
  const accessTtl = Number(t.expires_in) || 24 * 60 * 60;
  const row = {
    access_token: encryptSecret(t.access_token),
    access_expires_at: iso(now + accessTtl * 1000),
    updated_at: new Date().toISOString(),
  };
  if (t.open_id) row.open_id = t.open_id;
  if (t.refresh_token) row.refresh_token = encryptSecret(t.refresh_token);
  const refreshTtl = Number(t.refresh_expires_in);
  if (Number.isFinite(refreshTtl) && refreshTtl > 0) {
    row.refresh_expires_at = iso(now + refreshTtl * 1000);
  }
  if (t.scope) row.scope = t.scope;
  return row;
}

async function saveTikTokTokens(userId, t, extra = {}) {
  const { error } = await supabaseAdmin.from("tiktok_accounts").upsert(
    { user_id: userId, workspace_id: await workspaceIdForUser(userId), ...buildTikTokTokenRow(t), ...extra },
    { onConflict: "workspace_id" }
  );
  if (error) throw new Error(error.message);
  clearTikTokProfileThrottle(userId);
}

async function getTikTokAccount(userId) {
  return selectTokenRow("tiktok_accounts", userId);
}

async function getValidTikTokToken(userId) {
  const notConnected = () =>
    new HttpError(400, "TikTok account not connected", "TIKTOK_NOT_CONNECTED");
  const first = await getTikTokAccount(userId);
  if (!first) throw notConnected();
  if (isTokenFresh(first)) return first.access_token;
  return withLock(`tiktok-refresh:${userId}`, async () => {
    for (let attempt = 0; attempt < 2; attempt++) {
      const account = await getTikTokAccount(userId);
      if (!account) throw notConnected();
      if (isTokenFresh(account)) return account.access_token;
      if (!account.refresh_token || isPast(account.refresh_expires_at)) {
        throw reconnectError("TikTok", "TIKTOK_REFRESH_EXPIRED");
      }
      let refreshed;
      try {
        refreshed = await tiktokApi("/v2/oauth/token/", {
          form: {
            client_key: TIKTOK_CLIENT_KEY,
            client_secret: TIKTOK_CLIENT_SECRET,
            grant_type: "refresh_token",
            refresh_token: account.refresh_token,
          },
        });
      } catch (error) {
        if (error instanceof HttpError && error.code === "invalid_grant") {
          throw reconnectError("TikTok", "TIKTOK_REFRESH_EXPIRED");
        }
        throw error;
      }
      if (!refreshed?.access_token) {
        throw new HttpError(502, "TikTok returned an invalid token response", "TIKTOK_BAD_TOKEN_RESPONSE");
      }
      const applied = await updateTokensIfUnchanged(
        "tiktok_accounts",
        userId,
        account,
        buildTikTokTokenRow(refreshed)
      );
      if (applied) return refreshed.access_token;
    }
    throw new HttpError(409, "TikTok account changed during token refresh, please retry", "TIKTOK_REFRESH_CONFLICT");
  });
}

async function refreshTikTokProfile(userId, { force = false } = {}) {
  const lockKey = `tiktok-profile:${userId}:${force ? "force" : "normal"}`;
  return withLock(lockKey, async () => {
    const account = await getTikTokAccount(userId);
    if (!account) return { account: null, needsReconnect: false };
    const now = Date.now();
    const retryAt = tiktokProfileRetryAt.get(userId) || 0;
    if (now < retryAt) return { account, needsReconnect: false };
    const last = tiktokProfileRefreshedAt.get(userId) || 0;
    if (!force && now - last < TIKTOK_PROFILE_REFRESH_MS) {
      return { account, needsReconnect: false };
    }
    if (tiktokProfileRefreshedAt.size > 10_000) {
      tiktokProfileRefreshedAt.delete(tiktokProfileRefreshedAt.keys().next().value);
    }
    if (tiktokProfileRetryAt.size > 10_000) {
      tiktokProfileRetryAt.delete(tiktokProfileRetryAt.keys().next().value);
    }
    try {
      const accessToken = await getValidTikTokToken(userId);
      const info = await tiktokApi(
        "/v2/user/info/?fields=open_id,avatar_url,display_name",
        { method: "GET", token: accessToken }
      );
      const profile = info.data?.user;
      if (!profile?.avatar_url || !/^https:\/\//i.test(profile.avatar_url)) {
        tiktokProfileRefreshedAt.set(userId, now);
        tiktokProfileRetryAt.set(userId, now + TIKTOK_PROFILE_MIN_INTERVAL_MS);
        return { account, needsReconnect: false };
      }
      const displayName = profile.display_name || account.display_name;
      const { error } = await supabaseAdmin
        .from("tiktok_accounts")
        .update({ avatar_url: profile.avatar_url, display_name: displayName })
        .eq("workspace_id", await workspaceIdForUser(userId));
      if (error) {
        tiktokProfileRetryAt.set(userId, now + TIKTOK_PROFILE_TRANSIENT_RETRY_MS);
        return { account, needsReconnect: false };
      }
      tiktokProfileRefreshedAt.set(userId, now);
      tiktokProfileRetryAt.set(userId, now + TIKTOK_PROFILE_MIN_INTERVAL_MS);
      return {
        account: { ...account, avatar_url: profile.avatar_url, display_name: displayName },
        needsReconnect: false,
      };
    } catch (error) {
      if (
        error instanceof HttpError &&
        (error.code === "TIKTOK_REFRESH_EXPIRED" || error.code === "TIKTOK_NOT_CONNECTED")
      ) {
        tiktokProfileRetryAt.set(userId, now + TIKTOK_PROFILE_DEAD_RETRY_MS);
        return { account, needsReconnect: true };
      }
      tiktokProfileRetryAt.set(userId, now + TIKTOK_PROFILE_TRANSIENT_RETRY_MS);
      return { account, needsReconnect: false };
    }
  });
}

// ============================================================
// TIKTOK — UPLOAD
// ============================================================
function computeChunking(size) {
  const MB = 1024 * 1024;
  if (size <= 64 * MB) return { chunkSize: size, totalChunks: 1 };
  const chunkSize = 10 * MB;
  return { chunkSize, totalChunks: Math.ceil(size / chunkSize) };
}

async function putChunk(uploadUrl, part, mimeType, start, end, total) {
  const MAX_ATTEMPTS = 3;
  let lastError;
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
    try {
      const { response } = await fetchJson(
        uploadUrl,
        {
          method: "PUT",
          headers: {
            "Content-Type": mimeType,
            "Content-Range": `bytes ${start}-${end}/${total}`,
          },
          body: part,
        },
        120_000
      );
      if (response.ok || response.status === 206) return;
      if (response.status >= 400 && response.status < 500 && response.status !== 429) {
        throw new HttpError(502, `TikTok upload rejected (HTTP ${response.status})`, "TIKTOK_UPLOAD_REJECTED");
      }
      lastError = new Error(`HTTP ${response.status}`);
    } catch (error) {
      if (error instanceof HttpError && error.code === "TIKTOK_UPLOAD_REJECTED") throw error;
      lastError = error;
    }
    if (attempt < MAX_ATTEMPTS) await delay(attempt * 1000);
  }
  throw new HttpError(502, "TikTok upload failed, please retry", "TIKTOK_UPLOAD_FAILED");
}

async function uploadVideoToTikTok(uploadUrl, buffer, mimeType, chunking) {
  const { chunkSize, totalChunks } = chunking;
  for (let i = 0; i < totalChunks; i++) {
    const start = i * chunkSize;
    const end = i === totalChunks - 1 ? buffer.length - 1 : start + chunkSize - 1;
    const part = buffer.subarray(start, end + 1);
    await putChunk(uploadUrl, part, mimeType, start, end, buffer.length);
  }
}

// ============================================================
// TIKTOK — MODES / PRIVACY
// ============================================================
function resolvePrivacy(requested) {
  if (TIKTOK_SANDBOX || TIKTOK_FORCE_DRAFT) return "SELF_ONLY";
  const value = String(requested || "SELF_ONLY");
  return TIKTOK_PRIVACY_LEVELS.has(value) ? value : "SELF_ONLY";
}

function resolveVideoMode(requested) {
  if (TIKTOK_SANDBOX || TIKTOK_FORCE_DRAFT) return "draft";
  return requested === "draft" ? "draft" : "direct";
}

function brandFlags(fields, privacy) {
  const content = toBool(fields.brand_content_toggle);
  const organic = toBool(fields.brand_organic_toggle);
  if ((content || organic) && privacy === "SELF_ONLY") {
    throw new HttpError(
      400,
      "Branded content visibility cannot be set to private" +
        (TIKTOK_SANDBOX ? " (mode sandbox : SELF_ONLY forcé)" : ""),
      "BRANDED_CONTENT_PRIVATE"
    );
  }
  return content || organic
    ? { brand_content_toggle: content, brand_organic_toggle: organic }
    : {};
}

function buildPostInfo(fields) {
  const privacy = resolvePrivacy(fields.privacy_level);
  return {
    title: String(fields.title || "").slice(0, 2200),
    privacy_level: privacy,
    disable_comment: toBool(fields.disable_comment),
    disable_duet: toBool(fields.disable_duet),
    disable_stitch: toBool(fields.disable_stitch),
    ...brandFlags(fields, privacy),
  };
}

async function initTikTokPublish(accessToken, mode, postInfoFields, sourceInfo) {
  return mode === "draft"
    ? tiktokApi("/v2/post/publish/inbox/video/init/", {
        token: accessToken,
        json: { source_info: sourceInfo },
      })
    : tiktokApi("/v2/post/publish/video/init/", {
        token: accessToken,
        json: { post_info: buildPostInfo(postInfoFields), source_info: sourceInfo },
      });
}

const TIKTOK_PUBLISH_ID_PATTERN = /^[\w.:~-]+$/;
const TIKTOK_PUBLISH_ID_MAX = 64;
function isValidTikTokPublishId(value) {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= TIKTOK_PUBLISH_ID_MAX &&
    TIKTOK_PUBLISH_ID_PATTERN.test(value)
  );
}

// ============================================================
// TIKTOK — PHOTOS
// ============================================================
async function ensureTikTokMediaBucket() {
  const { error } = await supabaseAdmin.storage.createBucket(TIKTOK_MEDIA_BUCKET, { public: false });
  if (error && !/already exists|duplicate/i.test(error.message || "")) {
    console.warn("TikTok media bucket:", error.message);
  }
}

async function ensurePostMediaBucket() {
  const { error } = await supabaseAdmin.storage.createBucket(POST_MEDIA_BUCKET, { public: true });
  if (error && !/already exists|duplicate/i.test(error.message || "")) {
    console.warn("Post media bucket:", error.message);
  }
}

async function listStorageEntriesRecursively(bucket, prefix, depth = 0) {
  if (depth > 8) throw new Error(`Storage folder depth exceeded for ${bucket}`);
  const entries = [];
  let offset = 0;
  const pageSize = 100;
  while (true) {
    const { data, error } = await supabaseAdmin.storage
      .from(bucket)
      .list(prefix, { limit: pageSize, offset });
    if (error) throw dbError(`storage.${bucket}.list`, error);
    const page = Array.isArray(data) ? data : [];
    for (const item of page) {
      if (!item?.name) continue;
      const path = prefix ? `${prefix}/${item.name}` : item.name;
      if (item.id) {
        entries.push({ path, created_at: item.created_at ?? null });
      } else {
        entries.push(...await listStorageEntriesRecursively(bucket, path, depth + 1));
      }
    }
    if (page.length < pageSize) break;
    offset += pageSize;
  }
  return entries;
}

async function removeUserStoragePrefix(bucket, userId) {
  const entries = await listStorageEntriesRecursively(bucket, userId);
  const paths = entries.map((entry) => entry.path);
  for (let offset = 0; offset < paths.length; offset += 100) {
    const { error } = await supabaseAdmin.storage
      .from(bucket)
      .remove(paths.slice(offset, offset + 100));
    if (error) throw dbError(`storage.${bucket}.remove`, error);
  }
  return paths.length;
}

async function sweepTikTokMedia() {
  try {
    const entries = await listStorageEntriesRecursively(TIKTOK_MEDIA_BUCKET, "");
    const cutoff = Date.now() - TIKTOK_MEDIA_TTL_MS;
    const stale = entries
      .filter((entry) =>
        /(?:^|\/)[a-f0-9]{32}\.(?:jpg|webp)$/.test(entry.path) &&
        entry.created_at &&
        new Date(entry.created_at).getTime() < cutoff
      )
      .map((entry) => entry.path);
    for (let offset = 0; offset < stale.length; offset += 100) {
      const { error } = await supabaseAdmin.storage
        .from(TIKTOK_MEDIA_BUCKET)
        .remove(stale.slice(offset, offset + 100));
      if (error) throw error;
    }
  } catch (error) {
    console.warn("TikTok media sweep failed:", error?.message || error);
  }
}

async function removeTikTokPhotos(names) {
  try {
    await supabaseAdmin.storage.from(TIKTOK_MEDIA_BUCKET).remove(names);
  } catch {
    // balayage périodique
  }
}

async function storeTikTokPhotos(photos, userId) {
  const names = photos.map(
    (photo) =>
      `${userId}/${crypto.randomBytes(16).toString("hex")}.${
        photo.type === "image/webp" ? "webp" : "jpg"
      }`
  );
  try {
    const BATCH = 6;
    for (let i = 0; i < photos.length; i += BATCH) {
      await Promise.all(
        photos.slice(i, i + BATCH).map(async (photo, offset) => {
          const { error } = await supabaseAdmin.storage
            .from(TIKTOK_MEDIA_BUCKET)
            .upload(names[i + offset], photo.buffer, {
              contentType: photo.type,
              cacheControl: "3600",
              upsert: false,
            });
          if (error) throw error;
        })
      );
    }
  } catch (error) {
    await removeTikTokPhotos(names);
    throw error;
  }
  return names;
}

async function serveTikTokMedia(req, res, storagePath) {
  const fileName = storagePath.split("/").pop() || "media.jpg";
  if (req.method === "HEAD") {
    res.writeHead(200, {
      "Content-Type": fileName.endsWith(".webp") ? "image/webp" : "image/jpeg",
      "Content-Disposition": "inline",
      "Accept-Ranges": "none",
      "Cache-Control": "public, max-age=3600",
    });
    res.end();
    return;
  }
  const { data, error } = await supabaseAdmin.storage.from(TIKTOK_MEDIA_BUCKET).download(storagePath);
  if (error || !data) {
    sendJson(res, 404, { success: false, error: "Not found" });
    return;
  }
  const buffer = Buffer.from(await data.arrayBuffer());
  res.writeHead(200, {
    "Content-Type": fileName.endsWith(".webp") ? "image/webp" : "image/jpeg",
    "Content-Length": buffer.length,
    "Content-Disposition": "inline",
    "Accept-Ranges": "none",
    "Cache-Control": "public, max-age=3600",
  });
  res.end(buffer);
}

async function probePublicPhoto(imageUrl, index = 1, total = 1) {
  const label = total > 1 ? ` (photo ${index}/${total})` : "";
  let status = null;
  let contentType = null;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8_000);
    try {
      const response = await fetch(imageUrl, {
        method: "HEAD",
        signal: controller.signal,
        redirect: "manual",
      });
      status = response.status;
      contentType = response.headers.get("content-type");
    } finally {
      clearTimeout(timer);
    }
  } catch {
    throw new HttpError(502, `The photo URL is not reachable${label}. Check PUBLIC_API_URL.`, "PHOTO_URL_UNREACHABLE");
  }
  const okType = /^image\/(jpeg|webp)/i.test(contentType || "");
  if (status !== 200 || !okType) {
    throw new HttpError(502, `Invalid image${label} (HTTP ${status}, ${contentType || "no content-type"})`, "PHOTO_URL_INVALID");
  }
}

async function probePublicPhotos(imageUrls) {
  if (env("TIKTOK_SKIP_PHOTO_PROBE") === "1") return;
  const BATCH = 6;
  for (let i = 0; i < imageUrls.length; i += BATCH) {
    await Promise.all(
      imageUrls
        .slice(i, i + BATCH)
        .map((url, offset) => probePublicPhoto(url, i + offset + 1, imageUrls.length))
    );
  }
}

function buildPhotoPostInfo(mode, fields) {
  const caption = String(fields.title || "").trim();
  const postInfo = {
    title: caption.slice(0, 90),
    description: caption.slice(0, 4000),
  };
  if (mode !== "draft") {
    const privacy = resolvePrivacy(fields.privacy_level);
    postInfo.privacy_level = privacy;
    postInfo.disable_comment = toBool(fields.disable_comment);
    postInfo.auto_add_music = true;
    Object.assign(postInfo, brandFlags(fields, privacy));
  }
  return postInfo;
}

function resolvePhotoMode(requested) {
  if (TIKTOK_SANDBOX || TIKTOK_FORCE_DRAFT) return "draft";
  return requested === "draft" ? "draft" : "direct";
}

function initTikTokPhotoPublish(accessToken, mode, postInfo, imageUrls, coverIndex) {
  const payload = {
    post_info: postInfo,
    source_info: {
      source: "PULL_FROM_URL",
      photo_cover_index: coverIndex,
      photo_images: imageUrls,
    },
    post_mode: mode === "draft" ? "MEDIA_UPLOAD" : "DIRECT_POST",
    media_type: "PHOTO",
  };
  return tiktokApi("/v2/post/publish/content/init/", {
    token: accessToken,
    json: payload,
  });
}

// ============================================================
// PINTEREST
// ============================================================
async function pinterestApi(
  pathname,
  { method = "GET", base = PINTEREST_API_BASE, token, basic = false, form, json } = {}
) {
  const headers = { Accept: "application/json" };
  let body;
  if (basic) {
    headers.Authorization = `Basic ${Buffer.from(`${PINTEREST_APP_ID}:${PINTEREST_APP_SECRET}`).toString("base64")}`;
  } else if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  if (form) {
    headers["Content-Type"] = "application/x-www-form-urlencoded";
    body = new URLSearchParams(form).toString();
  } else if (json) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(json);
  }
  let result;
  try {
    result = await fetchJson(`${base}${pathname}`, { method, headers, body }, 20_000);
  } catch (error) {
    throw upstreamError("Pinterest", error);
  }
  const { response, data } = result;
  if (!response.ok) {
    const error = new HttpError(
      upstreamStatus(response.status),
      data.message ||
        data.error_description ||
        (typeof data.error === "string" ? data.error : "") ||
        `Pinterest error (HTTP ${response.status})`,
      data.code !== undefined ? String(data.code) : undefined
    );
    error.upstreamStatus = response.status;
    throw error;
  }
  return data;
}

function buildPinterestTokenRow(t, { replaceRefresh = false } = {}) {
  const now = Date.now();
  const accessTtl = Number(t.expires_in) || 30 * 24 * 60 * 60;
  const row = {
    access_token: encryptSecret(t.access_token),
    access_expires_at: iso(now + accessTtl * 1000),
    updated_at: new Date().toISOString(),
  };
  if (t.refresh_token) row.refresh_token = encryptSecret(t.refresh_token);
  else if (replaceRefresh) row.refresh_token = null;
  const refreshTtl = Number(t.refresh_token_expires_in);
  if (Number.isFinite(refreshTtl) && refreshTtl > 0) {
    row.refresh_expires_at = iso(now + refreshTtl * 1000);
  } else if (replaceRefresh) {
    row.refresh_expires_at = iso(now + 365 * 24 * 60 * 60 * 1000);
  }
  if (t.scope) row.scope = t.scope;
  else if (replaceRefresh) row.scope = null;
  return row;
}

async function savePinterestTokens(userId, t, extra = {}) {
  const { error } = await supabaseAdmin.from("pinterest_accounts").upsert(
    {
      user_id: userId,
      workspace_id: await workspaceIdForUser(userId),
      ...buildPinterestTokenRow(t, { replaceRefresh: true }),
      api_env: PINTEREST_ENVIRONMENT,
      ...extra,
    },
    { onConflict: "workspace_id" }
  );
  if (error) throw dbError("pinterest_accounts upsert", error);
}

async function getPinterestAccount(userId) {
  return selectTokenRow("pinterest_accounts", userId);
}

const pinterestAccountMatchesEnv = (account) =>
  Boolean(account) && account.api_env === PINTEREST_ENVIRONMENT;

const isPinterestInvalidGrant = (error) =>
  error instanceof HttpError &&
  (error.upstreamStatus === 400 ||
    error.upstreamStatus === 401 ||
    error.code === "invalid_grant");

async function getValidPinterestToken(userId) {
  const load = async () => {
    const account = await getPinterestAccount(userId);
    if (!account) throw new HttpError(400, "Pinterest account not connected", "PINTEREST_NOT_CONNECTED");
    if (!pinterestAccountMatchesEnv(account)) throw reconnectError("Pinterest", "PINTEREST_ENV_MISMATCH");
    return account;
  };
  const first = await load();
  if (isTokenFresh(first)) return first.access_token;
  return withLock(`pinterest-refresh:${userId}`, async () => {
    for (let attempt = 0; attempt < 2; attempt++) {
      const account = await load();
      if (isTokenFresh(account)) return account.access_token;
      if (!account.refresh_token || isPast(account.refresh_expires_at)) {
        throw reconnectError("Pinterest", "PINTEREST_REFRESH_EXPIRED");
      }
      let refreshed;
      try {
        refreshed = await pinterestApi("/oauth/token", {
          method: "POST",
          base: PINTEREST_OAUTH_BASE,
          basic: true,
          form: {
            grant_type: "refresh_token",
            refresh_token: account.refresh_token,
          },
        });
      } catch (error) {
        if (isPinterestInvalidGrant(error)) throw reconnectError("Pinterest", "PINTEREST_REFRESH_EXPIRED");
        throw error;
      }
      if (!refreshed?.access_token) {
        throw new HttpError(502, "Pinterest returned an invalid token response", "PINTEREST_BAD_TOKEN_RESPONSE");
      }
      const applied = await updateTokensIfUnchanged(
        "pinterest_accounts",
        userId,
        account,
        buildPinterestTokenRow(refreshed)
      );
      if (applied) return refreshed.access_token;
    }
    throw new HttpError(409, "Pinterest account changed during token refresh, please retry", "PINTEREST_REFRESH_CONFLICT");
  });
}

// ============================================================
// YOUTUBE
// ============================================================
async function googleRequest(requestUrl, { method = "GET", token, form, json } = {}) {
  const headers = { Accept: "application/json" };
  let body;
  if (token) headers.Authorization = `Bearer ${token}`;
  if (form) {
    headers["Content-Type"] = "application/x-www-form-urlencoded";
    body = new URLSearchParams(form).toString();
  } else if (json) {
    headers["Content-Type"] = "application/json; charset=UTF-8";
    body = JSON.stringify(json);
  }
  let result;
  try {
    result = await fetchJson(requestUrl, { method, headers, body }, 20_000);
  } catch (error) {
    throw upstreamError("Google", error);
  }
  const { response, data } = result;
  if (!response.ok) {
    const oauthError = typeof data.error === "string" ? data.error : undefined;
    throw new HttpError(
      upstreamStatus(response.status),
      data.error_description || data.error?.message || oauthError || `Google error (HTTP ${response.status})`,
      oauthError
    );
  }
  return data;
}

async function fetchYouTubeChannel(accessToken) {
  const data = await googleRequest(`${YOUTUBE_API_BASE}/channels?part=snippet&mine=true`, { token: accessToken });
  const channel = data.items?.[0];
  if (!channel) return null;
  const thumbnails = channel.snippet?.thumbnails || {};
  return {
    id: channel.id,
    title: channel.snippet?.title || null,
    customUrl: channel.snippet?.customUrl || null,
    avatarUrl: thumbnails.high?.url || thumbnails.medium?.url || thumbnails.default?.url || null,
  };
}

function buildYouTubeTokenRow(t) {
  const now = Date.now();
  const accessTtl = Number(t.expires_in) || 3600;
  const row = {
    access_token: encryptSecret(t.access_token),
    access_expires_at: iso(now + accessTtl * 1000),
    updated_at: new Date().toISOString(),
  };
  if (t.refresh_token) row.refresh_token = encryptSecret(t.refresh_token);
  if (t.scope) row.scope = t.scope;
  if (t.refresh_token_expires_in !== undefined) {
    row.refresh_expires_at = t.refresh_token_expires_in
      ? iso(now + Number(t.refresh_token_expires_in) * 1000)
      : null;
  }
  return row;
}

async function saveYouTubeTokens(userId, t, extra = {}) {
  const { error } = await supabaseAdmin
    .from("youtube_accounts")
    .upsert({ user_id: userId, workspace_id: await workspaceIdForUser(userId), ...buildYouTubeTokenRow(t), ...extra }, { onConflict: "workspace_id" });
  if (error) throw dbError("youtube_accounts upsert", error);
}

async function getYouTubeAccount(userId) {
  return selectTokenRow("youtube_accounts", userId);
}

const youtubeRefreshExpired = (account) =>
  !account.refresh_token ||
  Boolean(account.refresh_expires_at) && isPast(account.refresh_expires_at);

async function getValidYouTubeToken(userId) {
  const load = async () => {
    const account = await getYouTubeAccount(userId);
    if (!account) throw new HttpError(400, "YouTube account not connected", "YOUTUBE_NOT_CONNECTED");
    return account;
  };
  const first = await load();
  if (isTokenFresh(first)) return first.access_token;
  return withLock(`youtube-refresh:${userId}`, async () => {
    for (let attempt = 0; attempt < 2; attempt++) {
      const account = await load();
      if (isTokenFresh(account)) return account.access_token;
      if (youtubeRefreshExpired(account)) throw reconnectError("YouTube", "YOUTUBE_REFRESH_EXPIRED");
      let refreshed;
      try {
        refreshed = await googleRequest(GOOGLE_TOKEN_URL, {
          method: "POST",
          form: {
            client_id: YOUTUBE_CLIENT_ID,
            client_secret: YOUTUBE_CLIENT_SECRET,
            grant_type: "refresh_token",
            refresh_token: account.refresh_token,
          },
        });
      } catch (error) {
        if (error instanceof HttpError && error.code === "invalid_grant") {
          throw reconnectError("YouTube", "YOUTUBE_REFRESH_EXPIRED");
        }
        throw error;
      }
      if (!refreshed?.access_token) {
        throw new HttpError(502, "Google returned an invalid token response", "YOUTUBE_BAD_TOKEN_RESPONSE");
      }
      const applied = await updateTokensIfUnchanged(
        "youtube_accounts",
        userId,
        account,
        buildYouTubeTokenRow(refreshed)
      );
      if (applied) return refreshed.access_token;
    }
    throw new HttpError(409, "YouTube account changed during token refresh, please retry", "YOUTUBE_REFRESH_CONFLICT");
  });
}

const YOUTUBE_FRIENDLY_ERRORS = {
  quotaExceeded: "YouTube daily quota reached for this app. Please try again tomorrow.",
  dailyLimitExceeded: "YouTube daily quota reached for this app. Please try again tomorrow.",
  uploadLimitExceeded: "This YouTube channel has reached its daily upload limit. Please try again later.",
  youtubeSignupRequired: "This Google account has no YouTube channel. Create one on youtube.com, then reconnect.",
  forbidden: "YouTube refused this upload for this channel.",
  invalidTitle: "Invalid YouTube title.",
  invalidDescription: "Invalid YouTube description.",
  invalidTags: "Invalid YouTube tags.",
  invalidPublishAt: "Invalid scheduled date. Pick a date in the future.",
  invalidVideoMetadata: "YouTube rejected the video metadata.",
  mediaBodyRequired: "The video file is empty.",
  videoTooLong: "This video is too long for your YouTube account.",
};

function youtubeApiError(status, data) {
  const reason =
    data?.error?.errors?.[0]?.reason ||
    (typeof data?.error === "string" ? data.error : undefined) ||
    data?.error?.status;
  if (status === 401 || reason === "authError" || reason === "invalid_grant") {
    return reconnectError("YouTube", "YOUTUBE_REFRESH_EXPIRED");
  }
  console.warn("[youtube] erreur Google :", status, JSON.stringify(data?.error || data).slice(0, 400));
  if (reason === "insufficientPermissions") {
    return new HttpError(409, "YouTube permission missing, please reconnect your YouTube account.", "YOUTUBE_SCOPE_MISSING");
  }
  if (reason === "quotaExceeded" || reason === "dailyLimitExceeded") {
    return new HttpError(429, YOUTUBE_FRIENDLY_ERRORS[reason], reason);
  }
  return new HttpError(
    upstreamStatus(status),
    YOUTUBE_FRIENDLY_ERRORS[reason] || data?.error?.message || `YouTube error (HTTP ${status})`,
    reason
  );
}

function parseYouTubeTags(raw) {
  const text = String(raw || "").trim();
  let list = [];
  if (text) {
    try {
      const parsed = JSON.parse(text);
      list = Array.isArray(parsed) ? parsed : [];
    } catch {
      list = text.split(",");
    }
  }
  const tags = [];
  let total = 0;
  for (const item of list) {
    const tag = String(item).replace(/[<>,"]/g, "").trim().slice(0, 100);
    if (!tag || tags.includes(tag)) continue;
    const cost = tag.length + (tag.includes(" ") ? 2 : 0) + 1;
    if (total + cost > 500) break;
    tags.push(tag);
    total += cost;
  }
  return tags;
}

function buildYouTubeMetadata(fields) {
  const title = String(fields.title || "").replace(/[<>]/g, "").trim();
  if (!title) throw new HttpError(400, "A title is required for YouTube videos.", "YOUTUBE_TITLE_REQUIRED");
  if (title.length > YOUTUBE_TITLE_MAX) throw new HttpError(400, `The YouTube title must be at most ${YOUTUBE_TITLE_MAX} characters.`, "YOUTUBE_TITLE_TOO_LONG");
  const description = String(fields.description || "").replace(/[<>]/g, "").trim();
  if (Buffer.byteLength(description, "utf8") > YOUTUBE_DESCRIPTION_MAX_BYTES) {
    throw new HttpError(400, "The YouTube description is too long (max 5,000 characters).", "YOUTUBE_DESCRIPTION_TOO_LONG");
  }
  if (fields.made_for_kids !== "true" && fields.made_for_kids !== "false") {
    throw new HttpError(400, "Tell YouTube if this video is made for kids.", "YOUTUBE_MADE_FOR_KIDS_REQUIRED");
  }
  let privacy = YOUTUBE_PRIVACY_LEVELS.has(fields.privacy_level) ? fields.privacy_level : "private";
  let publishAt = null;
  if (fields.publish_at) {
    const date = new Date(fields.publish_at);
    if (Number.isNaN(date.getTime()) || date.getTime() < Date.now() + 60_000) {
      throw new HttpError(400, "Pick a date and time in the future.", "YOUTUBE_PUBLISH_AT_INVALID");
    }
    publishAt = date.toISOString();
    privacy = "private";
  }
  const tags = parseYouTubeTags(fields.tags);
  const categoryId = /^\d{1,3}$/.test(String(fields.category_id || "")) ? String(fields.category_id) : "22";
  const license = fields.license === "creativeCommon" ? "creativeCommon" : "youtube";
  const notifySubscribers = fields.notify_subscribers !== "false";
  return {
    privacy,
    publishAt,
    notifySubscribers,
    metadata: {
      snippet: { title, description, categoryId, ...(tags.length > 0 ? { tags } : {}) },
      status: {
        privacyStatus: privacy,
        selfDeclaredMadeForKids: fields.made_for_kids === "true",
        embeddable: fields.allow_embedding !== "false",
        license,
        ...(publishAt ? { publishAt } : {}),
      },
    },
  };
}

async function initYouTubeUpload(accessToken, metadata, size, mimeType, notifySubscribers = true) {
  let result;
  try {
    result = await fetchJson(
      `${YOUTUBE_UPLOAD_URL}?uploadType=resumable&part=snippet,status&notifySubscribers=${notifySubscribers}`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${accessToken}`,
          "Content-Type": "application/json; charset=UTF-8",
          "X-Upload-Content-Length": String(size),
          "X-Upload-Content-Type": mimeType,
        },
        body: JSON.stringify(metadata),
      },
      30_000
    );
  } catch (error) {
    throw upstreamError("YouTube", error);
  }
  const { response, data } = result;
  if (!response.ok) throw youtubeApiError(response.status, data);
  const location = response.headers.get("location");
  if (!location || !location.startsWith("https://www.googleapis.com/")) {
    throw new HttpError(502, "YouTube did not return a valid upload URL", "YOUTUBE_NO_UPLOAD_URL");
  }
  return location;
}

async function youtubePut(uploadUrl, headers, body) {
  const { response, data } = await fetchJson(uploadUrl, { method: "PUT", headers, body, redirect: "manual" }, 120_000);
  if (response.status === 200 || response.status === 201) return { done: true, video: data };
  if (response.status === 308) {
    const match = /bytes=0-(\d+)/.exec(response.headers.get("range") || "");
    return { done: false, next: match ? Number(match[1]) + 1 : 0 };
  }
  const error = new Error(`HTTP ${response.status}`);
  error.status = response.status;
  error.data = data;
  throw error;
}

async function uploadVideoToYouTube(uploadUrl, buffer, mimeType) {
  const total = buffer.length;
  let offset = 0;
  let failures = 0;
  while (true) {
    try {
      const end = Math.min(offset + YOUTUBE_CHUNK_SIZE, total) - 1;
      const result = await youtubePut(
        uploadUrl,
        { "Content-Type": mimeType, "Content-Range": `bytes ${offset}-${end}/${total}` },
        buffer.subarray(offset, end + 1)
      );
      if (result.done) return result.video;
      if (result.next <= offset) throw Object.assign(new Error("No progress"), { status: 500 });
      offset = result.next;
    } catch (error) {
      const status = error?.status;
      if (status && status < 500 && status !== 429) throw youtubeApiError(status, error.data);
      failures++;
      if (failures > 5) {
        throw new HttpError(502, "YouTube upload failed, please retry", "YOUTUBE_UPLOAD_FAILED");
      }
      await delay(failures * 1000);
      try {
        const query = await youtubePut(uploadUrl, { "Content-Range": `bytes */${total}` }, undefined);
        if (query.done) return query.video;
        offset = query.next;
      } catch {
        // retry
      }
    }
  }
}

// ------------------------------------------------------------
// YOUTUBE — LECTURE DES VIDÉOS & COMMENTAIRES
// ------------------------------------------------------------
async function youtubeGet(pathname, params, token) {
  const query = new URLSearchParams(params).toString();
  let result;
  try {
    result = await fetchJson(
      `${YOUTUBE_API_BASE}${pathname}?${query}`,
      { headers: { Authorization: `Bearer ${token}`, Accept: "application/json" } },
      20_000
    );
  } catch (error) {
    throw upstreamError("YouTube", error);
  }
  if (!result.response.ok) throw youtubeApiError(result.response.status, result.data);
  return result.data;
}

async function getYouTubeReader(userId, { comments = false } = {}) {
  const account = await getYouTubeAccount(userId);
  if (!account) {
    throw new HttpError(400, "YouTube account not connected", "YOUTUBE_NOT_CONNECTED");
  }
  const scopes = String(account.scope || "").split(/[\s,]+/).filter(Boolean);
  const needed = comments ? [YOUTUBE_FORCE_SSL_SCOPE] : YOUTUBE_READ_SCOPES;
  if (!scopes.some((s) => needed.includes(s))) {
    throw new HttpError(
      409,
      "YouTube permission missing, please reconnect your YouTube account.",
      "YOUTUBE_SCOPE_MISSING"
    );
  }
  if (!account.channel_id) {
    throw new HttpError(409, "YouTube channel unknown, please reconnect.", "YOUTUBE_CHANNEL_MISSING");
  }
  const token = await getValidYouTubeToken(userId);
  return { token, channelId: account.channel_id };
}

function formatYouTubeReply(comment, channelId) {
  const s = comment?.snippet || {};
  return {
    id: comment?.id,
    text: s.textDisplay || s.textOriginal || "",
    author_name: s.authorDisplayName || "",
    author_avatar: s.authorProfileImageUrl || null,
    published_at: s.publishedAt || null,
    is_own: (s.authorChannelId?.value || null) === channelId,
  };
}

function formatYouTubeThread(item, channelId) {
  const top = item.snippet?.topLevelComment?.snippet || {};
  const replies = item.replies?.comments || [];
  const authorChannelId = top.authorChannelId?.value || null;
  return {
    id: item.id,
    video_id: item.snippet?.videoId || top.videoId || null,
    text: top.textDisplay || top.textOriginal || "",
    author_name: top.authorDisplayName || "",
    author_avatar: top.authorProfileImageUrl || null,
    author_channel_id: authorChannelId,
    published_at: top.publishedAt || null,
    like_count: Number(top.likeCount || 0),
    reply_count: Number(item.snippet?.totalReplyCount || 0),
    answered: replies.some((r) => r.snippet?.authorChannelId?.value === channelId),
    is_own: authorChannelId === channelId,
    is_read: false,
    can_reply: Boolean(item.snippet?.canReply),
    replies: replies.map((r) => formatYouTubeReply(r, channelId)),
  };
}

async function getReadCommentIds(userId, ids) {
  if (ids.length === 0) return new Set();
  const { data, error } = await supabaseAdmin
    .from("youtube_comment_reads")
    .select("comment_id")
    .eq("user_id", userId)
    .in("comment_id", ids);
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      console.warn("[youtube] table youtube_comment_reads manquante");
      return new Set();
    }
    throw dbError("youtube_comment_reads.select", error);
  }
  return new Set((data || []).map((row) => row.comment_id));
}

// ============================================================
// YOUTUBE INSIGHTS — HELPERS & CACHE
// ============================================================
const youtubeInsightsCache = new Map();
const INSIGHTS_CACHE_TTL_MS = 5 * 60 * 1000;

function getCachedInsights(key) {
  const entry = youtubeInsightsCache.get(key);
  if (!entry) return null;
  if (Date.now() > entry.expires) {
    youtubeInsightsCache.delete(key);
    return null;
  }
  return entry.data;
}

function setCachedInsights(key, data) {
  if (youtubeInsightsCache.size >= 100) {
    youtubeInsightsCache.delete(youtubeInsightsCache.keys().next().value);
  }
  youtubeInsightsCache.set(key, {
    data,
    expires: Date.now() + INSIGHTS_CACHE_TTL_MS,
  });
}

setInterval(() => {
  const now = Date.now();
  for (const [key, entry] of youtubeInsightsCache) {
    if (entry.expires <= now) youtubeInsightsCache.delete(key);
  }
}, 60_000).unref?.();

function parseDurationToSeconds(duration) {
  if (!duration) return 0;
  const match = duration.match(/PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?/);
  if (!match) return 0;
  const hours = Number(match[1] || 0);
  const minutes = Number(match[2] || 0);
  const seconds = Number(match[3] || 0);
  return hours * 3600 + minutes * 60 + seconds;
}

function isShortVideo(durationIso) {
  return parseDurationToSeconds(durationIso) <= 60;
}

async function fetchVideosInPeriod(ytToken, uploadsPlaylistId, startDate, endDate) {
  const videosMap = new Map();
  let pageToken = null;
  const startMs = new Date(startDate).getTime();
  const endMs = new Date(endDate).getTime() + 24 * 60 * 60 * 1000;

  while (true) {
    const params = new URLSearchParams({
      part: "contentDetails",
      playlistId: uploadsPlaylistId,
      maxResults: "50",
    });
    if (pageToken) params.set("pageToken", pageToken);

    const data = await googleRequest(`${YOUTUBE_API_BASE}/playlistItems?${params.toString()}`, { token: ytToken });

    const items = data.items || [];
    let shouldStop = false;

    for (const item of items) {
      const pubAtStr = item.contentDetails?.videoPublishedAt;
      if (!pubAtStr) continue;

      const pubMs = new Date(pubAtStr).getTime();

      if (pubMs < startMs) {
        shouldStop = true;
        break;
      }

      if (pubMs >= startMs && pubMs <= endMs) {
        videosMap.set(item.contentDetails.videoId, {
          id: item.contentDetails.videoId,
          published_at: pubAtStr,
        });
      }
    }

    if (shouldStop || !data.nextPageToken) break;
    pageToken = data.nextPageToken;
  }

  if (videosMap.size === 0) return [];

  const videoIds = Array.from(videosMap.keys());

  const detailsMap = new Map();
  for (let i = 0; i < videoIds.length; i += 50) {
    const batchIds = videoIds.slice(i, i + 50);
    const params = new URLSearchParams({
      part: "snippet,contentDetails,status",
      id: batchIds.join(","),
    });
    const data = await googleRequest(`${YOUTUBE_API_BASE}/videos?${params.toString()}`, { token: ytToken });

    for (const v of (data.items || [])) {
      const publishAt = v.status?.publishAt || null;
      const isScheduled = Boolean(
        publishAt && new Date(publishAt).getTime() > Date.now()
      );
      detailsMap.set(v.id, {
        title: v.snippet?.title || "Sans titre",
        thumbnail: v.snippet?.thumbnails?.medium?.url || v.snippet?.thumbnails?.default?.url || null,
        duration: v.contentDetails?.duration || "PT0S",
        status: isScheduled ? "scheduled" : "published",
        publish_at: publishAt,
      });
    }
  }

  const statsMap = new Map();

  const chunks = [];
  for (let i = 0; i < videoIds.length; i += 500) {
    chunks.push(videoIds.slice(i, i + 500));
  }

  for (const chunkIds of chunks) {
    const params = new URLSearchParams({
      ids: "channel==MINE",
      startDate: startDate,
      endDate: endDate,
      dimensions: "video",
      metrics: "views,likes,comments,shares",
      filters: `video==${chunkIds.join(",")}`,
    });

    try {
      const report = await googleRequest(`${YOUTUBE_ANALYTICS_API}?${params.toString()}`, { token: ytToken });
      const rows = report.rows || [];
      const headers = report.columnHeaders || [];

      const idxVideo = headers.findIndex(h => h.name === "video");
      const idxViews = headers.findIndex(h => h.name === "views");
      const idxLikes = headers.findIndex(h => h.name === "likes");
      const idxComments = headers.findIndex(h => h.name === "comments");
      const idxShares = headers.findIndex(h => h.name === "shares");

      for (const row of rows) {
        const vidId = row[idxVideo];
        if (vidId) {
          statsMap.set(vidId, {
            views: Number(row[idxViews] || 0),
            likes: Number(row[idxLikes] || 0),
            comments: Number(row[idxComments] || 0),
            shares: Number(row[idxShares] || 0),
          });
        }
      }
    } catch (err) {
      console.warn("[youtube] analytics video stats failed for chunk:", err.message);
    }
  }

  return videoIds.map(id => {
    const info = videosMap.get(id);
    const details = detailsMap.get(id) || {};
    const stats = statsMap.get(id) || { views: 0, likes: 0, comments: 0, shares: 0 };

    return {
      id,
      title: details.title,
      thumbnail: details.thumbnail,
      published_at: info.published_at,
      is_short: isShortVideo(details.duration),
      status: details.status || "published",
      publish_at: details.publish_at || null,
      ...stats,
    };
  });
}

// ============================================================
// GOOGLE DRIVE
// ============================================================
function buildGDriveTokenRow(t) {
  const accessTtl = Number(t.expires_in) || 3600;
  const row = {
    access_token: encryptSecret(t.access_token),
    access_expires_at: iso(Date.now() + accessTtl * 1000),
    updated_at: new Date().toISOString(),
  };
  if (t.refresh_token) row.refresh_token = encryptSecret(t.refresh_token);
  if (t.scope) row.scope = t.scope;
  return row;
}

async function saveGDriveTokens(userId, t, extra = {}) {
  const { error } = await supabaseAdmin
    .from("google_drive_accounts")
    .upsert({ user_id: userId, workspace_id: await workspaceIdForUser(userId), ...buildGDriveTokenRow(t), ...extra }, { onConflict: "workspace_id" });
  if (error) throw dbError("google_drive_accounts upsert", error);
}

const getGDriveAccount = (userId) => selectTokenRow("google_drive_accounts", userId);

async function getValidGDriveToken(userId) {
  const load = async () => {
    const account = await getGDriveAccount(userId);
    if (!account) throw new HttpError(400, "Google Drive account not connected", "GDRIVE_NOT_CONNECTED");
    return account;
  };
  const first = await load();
  if (isTokenFresh(first)) return first.access_token;
  return withLock(`gdrive-refresh:${userId}`, async () => {
    for (let attempt = 0; attempt < 2; attempt++) {
      const account = await load();
      if (isTokenFresh(account)) return account.access_token;
      if (!account.refresh_token) throw reconnectError("Google Drive", "GDRIVE_REFRESH_EXPIRED");
      let refreshed;
      try {
        refreshed = await googleRequest(GOOGLE_TOKEN_URL, {
          method: "POST",
          form: {
            client_id: GDRIVE_CLIENT_ID,
            client_secret: GDRIVE_CLIENT_SECRET,
            grant_type: "refresh_token",
            refresh_token: account.refresh_token,
          },
        });
      } catch (error) {
        if (error instanceof HttpError && error.code === "invalid_grant") {
          throw reconnectError("Google Drive", "GDRIVE_REFRESH_EXPIRED");
        }
        throw error;
      }
      if (!refreshed?.access_token) {
        throw new HttpError(502, "Google returned an invalid token response", "GDRIVE_BAD_TOKEN_RESPONSE");
      }
      const applied = await updateTokensIfUnchanged(
        "google_drive_accounts",
        userId,
        account,
        buildGDriveTokenRow(refreshed)
      );
      if (applied) return refreshed.access_token;
    }
    throw new HttpError(409, "Google Drive account changed during token refresh, please retry", "GDRIVE_REFRESH_CONFLICT");
  });
}

async function gdriveRequest(requestUrl, { method = "GET", token, headers = {}, body, timeoutMs = 20_000 } = {}) {
  let result;
  try {
    result = await fetchJson(
      requestUrl,
      { method, headers: { Authorization: `Bearer ${token}`, Accept: "application/json", ...headers }, body },
      timeoutMs
    );
  } catch (error) {
    throw upstreamError("Google Drive", error);
  }
  const { response, data } = result;
  if (!response.ok) {
    const reason = data?.error?.errors?.[0]?.reason || data?.error?.status;
    if (response.status === 401) throw reconnectError("Google Drive", "GDRIVE_REFRESH_EXPIRED");
    if (reason === "insufficientPermissions" || reason === "ACCESS_TOKEN_SCOPE_INSUFFICIENT") {
      throw new HttpError(409, "Google Drive permission missing, please reconnect your Google Drive account.", "GDRIVE_SCOPE_MISSING");
    }
    if (reason === "storageQuotaExceeded") throw new HttpError(400, "Your Google Drive is full.", reason);
    if (reason === "rateLimitExceeded" || reason === "userRateLimitExceeded") {
      throw new HttpError(429, "Google Drive rate limit reached. Please try again shortly.", reason);
    }
    throw new HttpError(
      upstreamStatus(response.status),
      data?.error?.message || `Google Drive error (HTTP ${response.status})`,
      reason
    );
  }
  return data;
}

const GDRIVE_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;
function parseGDriveFolderId(value) {
  const id = String(value ?? "").trim();
  if (!id || id === "root") return "root";
  if (!GDRIVE_ID_PATTERN.test(id)) throw new HttpError(400, "Invalid Google Drive folder id", "INVALID_GDRIVE_ID");
  return id;
}

// ============================================================
// GOOGLE PHOTOS
// ============================================================
function buildGPhotosTokenRow(t) {
  const row = {
    access_token: encryptSecret(t.access_token),
    access_expires_at: iso(Date.now() + (Number(t.expires_in) || 3600) * 1000),
    updated_at: new Date().toISOString(),
  };
  if (t.refresh_token) row.refresh_token = encryptSecret(t.refresh_token);
  if (t.scope) row.scope = t.scope;
  return row;
}

async function saveGPhotosTokens(userId, t, extra = {}) {
  const { error } = await supabaseAdmin
    .from("google_photos_accounts")
    .upsert({ user_id: userId, workspace_id: await workspaceIdForUser(userId), ...buildGPhotosTokenRow(t), ...extra }, { onConflict: "workspace_id" });
  if (error) throw dbError("google_photos_accounts upsert", error);
}

const getGPhotosAccount = (userId) => selectTokenRow("google_photos_accounts", userId);

async function getValidGPhotosToken(userId) {
  const load = async () => {
    const account = await getGPhotosAccount(userId);
    if (!account) throw new HttpError(400, "Google Photos account not connected", "GPHOTOS_NOT_CONNECTED");
    return account;
  };
  const first = await load();
  if (isTokenFresh(first)) return first.access_token;
  return withLock(`gphotos-refresh:${userId}`, async () => {
    for (let attempt = 0; attempt < 2; attempt++) {
      const account = await load();
      if (isTokenFresh(account)) return account.access_token;
      if (!account.refresh_token) throw reconnectError("Google Photos", "GPHOTOS_REFRESH_EXPIRED");
      let refreshed;
      try {
        refreshed = await googleRequest(GOOGLE_TOKEN_URL, {
          method: "POST",
          form: {
            client_id: GPHOTOS_CLIENT_ID,
            client_secret: GPHOTOS_CLIENT_SECRET,
            grant_type: "refresh_token",
            refresh_token: account.refresh_token,
          },
        });
      } catch (error) {
        if (error instanceof HttpError && error.code === "invalid_grant") {
          throw reconnectError("Google Photos", "GPHOTOS_REFRESH_EXPIRED");
        }
        throw error;
      }
      if (!refreshed?.access_token) {
        throw new HttpError(502, "Google returned an invalid token response", "GPHOTOS_BAD_TOKEN_RESPONSE");
      }
      const applied = await updateTokensIfUnchanged(
        "google_photos_accounts", userId, account, buildGPhotosTokenRow(refreshed)
      );
      if (applied) return refreshed.access_token;
    }
    throw new HttpError(409, "Google Photos account changed during token refresh, please retry", "GPHOTOS_REFRESH_CONFLICT");
  });
}

async function gphotosPicker(pathname, { method = "GET", token, json } = {}) {
  let result;
  try {
    result = await fetchJson(
      `${GPHOTOS_PICKER_API}${pathname}`,
      {
        method,
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/json",
          ...(json ? { "Content-Type": "application/json" } : {}),
        },
        body: json ? JSON.stringify(json) : undefined,
      },
      20_000
    );
  } catch (error) {
    throw upstreamError("Google Photos", error);
  }
  const { response, data } = result;
  if (!response.ok) {
    if (response.status === 401) throw reconnectError("Google Photos", "GPHOTOS_REFRESH_EXPIRED");
    if (response.status === 403) {
      throw new HttpError(409, "Google Photos permission missing, please reconnect.", "GPHOTOS_SCOPE_MISSING");
    }
    throw new HttpError(
      upstreamStatus(response.status),
      data?.error?.message || `Google Photos error (HTTP ${response.status})`,
      data?.error?.status
    );
  }
  return data;
}

function parseGPhotosSessionId(value) {
  const id = String(value ?? "").trim();
  if (!GPHOTOS_SESSION_ID.test(id)) throw new HttpError(400, "Invalid session id", "INVALID_GPHOTOS_SESSION");
  return id;
}

function isGoogleMediaHost(hostname) {
  const h = hostname.toLowerCase();
  return h === "googleusercontent.com" || h.endsWith(".googleusercontent.com");
}

// ============================================================
// CANVA
// ============================================================
const canvaPkce = new Map();
const CANVA_PKCE_TTL_MS = 10 * 60 * 1000;

function createCanvaPkce(state) {
  const now = Date.now();
  for (const [key, entry] of canvaPkce) {
    if (entry.expires <= now) canvaPkce.delete(key);
  }
  if (canvaPkce.size > 5_000) canvaPkce.delete(canvaPkce.keys().next().value);
  const verifier = crypto.randomBytes(48).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  canvaPkce.set(sha256(state), { verifier, expires: now + CANVA_PKCE_TTL_MS });
  return challenge;
}

function takeCanvaVerifier(state) {
  const key = sha256(state);
  const entry = canvaPkce.get(key);
  canvaPkce.delete(key);
  return entry && entry.expires > Date.now() ? entry.verifier : null;
}

async function canvaApi(pathname, { method = "GET", token, basic = false, form, json } = {}) {
  const headers = { Accept: "application/json" };
  let body;
  if (basic) {
    headers.Authorization = "Basic " + Buffer.from(`${CANVA_CLIENT_ID}:${CANVA_CLIENT_SECRET}`).toString("base64");
  } else if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  if (form) {
    headers["Content-Type"] = "application/x-www-form-urlencoded";
    body = new URLSearchParams(form).toString();
  } else if (json) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(json);
  }
  let result;
  try {
    result = await fetchJson(`${CANVA_API_BASE}${pathname}`, { method, headers, body }, 20_000);
  } catch (error) {
    throw upstreamError("Canva", error);
  }
  const { response, data } = result;
  if (!response.ok) {
    const error = new HttpError(
      upstreamStatus(response.status),
      data.message ||
        data.error_description ||
        (typeof data.error === "string" ? data.error : "") ||
        `Canva error (HTTP ${response.status})`,
      data.code || (typeof data.error === "string" ? data.error : undefined)
    );
    error.upstreamStatus = response.status;
    throw error;
  }
  return data;
}

function buildCanvaTokenRow(t) {
  const accessTtl = Number(t.expires_in) || 4 * 60 * 60;
  const row = {
    access_token: encryptSecret(t.access_token),
    access_expires_at: iso(Date.now() + accessTtl * 1000),
    updated_at: new Date().toISOString(),
  };
  if (t.refresh_token) row.refresh_token = encryptSecret(t.refresh_token);
  if (t.scope) row.scope = t.scope;
  return row;
}

async function saveCanvaTokens(userId, t, extra = {}) {
  const { error } = await supabaseAdmin
    .from("canva_accounts")
    .upsert({ user_id: userId, workspace_id: await workspaceIdForUser(userId), ...buildCanvaTokenRow(t), ...extra }, { onConflict: "workspace_id" });
  if (error) throw dbError("canva_accounts upsert", error);
}

const getCanvaAccount = (userId) => selectTokenRow("canva_accounts", userId);

async function getValidCanvaToken(userId) {
  const load = async () => {
    const account = await getCanvaAccount(userId);
    if (!account) throw new HttpError(400, "Canva account not connected", "CANVA_NOT_CONNECTED");
    return account;
  };
  const first = await load();
  if (isTokenFresh(first)) return first.access_token;
  return withLock(`canva-refresh:${userId}`, async () => {
    for (let attempt = 0; attempt < 2; attempt++) {
      const account = await load();
      if (isTokenFresh(account)) return account.access_token;
      if (!account.refresh_token) throw reconnectError("Canva", "CANVA_REFRESH_EXPIRED");
      let refreshed;
      try {
        refreshed = await canvaApi("/oauth/token", {
          method: "POST",
          basic: true,
          form: { grant_type: "refresh_token", refresh_token: account.refresh_token },
        });
      } catch (error) {
        if (
          error instanceof HttpError &&
          (error.upstreamStatus === 400 ||
            error.upstreamStatus === 401 ||
            error.code === "invalid_grant")
        ) {
          throw reconnectError("Canva", "CANVA_REFRESH_EXPIRED");
        }
        throw error;
      }
      if (!refreshed?.access_token) {
        throw new HttpError(502, "Canva returned an invalid token response", "CANVA_BAD_TOKEN_RESPONSE");
      }
      const applied = await updateTokensIfUnchanged(
        "canva_accounts",
        userId,
        account,
        buildCanvaTokenRow(refreshed)
      );
      if (applied) return refreshed.access_token;
    }
    throw new HttpError(409, "Canva account changed during token refresh, please retry", "CANVA_REFRESH_CONFLICT");
  });
}

// ============================================================
// DROPBOX
// ============================================================
const DROPBOX_FRIENDLY_ERRORS = {
  insufficient_space: "Your Dropbox is full.",
  "path/not_found": "File or folder not found in Dropbox.",
  "path/conflict": "A file already exists at this path.",
  "path/malformed_path": "Invalid Dropbox path.",
  missing_scope: "Dropbox permission missing, please reconnect your Dropbox account.",
};

const dropboxArgHeader = (obj) =>
  JSON.stringify(obj).replace(/[\u007f-\uffff]/g, (c) =>
    "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")
  );

function dropboxApiError(response, data) {
  const summary = String(data?.error_summary || "");
  const tag = data?.error?.[".tag"];
  if (response.status === 401) {
    return reconnectError("Dropbox", "DROPBOX_REFRESH_EXPIRED");
  }
  if (tag === "missing_scope") {
    return new HttpError(409, DROPBOX_FRIENDLY_ERRORS.missing_scope, "DROPBOX_SCOPE_MISSING");
  }
  const key = Object.keys(DROPBOX_FRIENDLY_ERRORS).find((k) => summary.startsWith(k) || summary.includes(k));
  const error = new HttpError(
    response.status === 429 ? 429 : response.status >= 500 ? 502 : 400,
    (key && DROPBOX_FRIENDLY_ERRORS[key]) || summary || `Dropbox error (HTTP ${response.status})`,
    key || "DROPBOX_ERROR"
  );
  error.upstreamStatus = response.status;
  return error;
}

async function dropboxRpc(pathname, { token, json } = {}) {
  const headers = { Authorization: `Bearer ${token}` };
  let body;
  if (json) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(json);
  }
  let result;
  try {
    result = await fetchJson(`${DROPBOX_API}${pathname}`, { method: "POST", headers, body }, 20_000);
  } catch (error) {
    throw upstreamError("Dropbox", error);
  }
  if (!result.response.ok) throw dropboxApiError(result.response, result.data);
  return result.data;
}

async function dropboxToken(form) {
  let result;
  try {
    result = await fetchJson(
      DROPBOX_TOKEN_URL,
      {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          client_id: DROPBOX_APP_KEY,
          client_secret: DROPBOX_APP_SECRET,
          ...form,
        }).toString(),
      },
      20_000
    );
  } catch (error) {
    throw upstreamError("Dropbox", error);
  }
  const { response, data } = result;
  if (!response.ok) {
    const error = new HttpError(
      upstreamStatus(response.status),
      data.error_description || (typeof data.error === "string" ? data.error : "") || `Dropbox error (HTTP ${response.status})`,
      typeof data.error === "string" ? data.error : undefined
    );
    error.upstreamStatus = response.status;
    throw error;
  }
  return data;
}

function buildDropboxTokenRow(t) {
  const accessTtl = Number(t.expires_in) || 4 * 60 * 60;
  const row = {
    access_token: encryptSecret(t.access_token),
    access_expires_at: iso(Date.now() + accessTtl * 1000),
    updated_at: new Date().toISOString(),
  };
  if (t.refresh_token) row.refresh_token = encryptSecret(t.refresh_token);
  if (t.scope) row.scope = t.scope;
  if (t.account_id) row.account_id = t.account_id;
  return row;
}

async function saveDropboxTokens(userId, t, extra = {}) {
  const { error } = await supabaseAdmin
    .from("dropbox_accounts")
    .upsert({ user_id: userId, workspace_id: await workspaceIdForUser(userId), ...buildDropboxTokenRow(t), ...extra }, { onConflict: "workspace_id" });
  if (error) throw dbError("dropbox_accounts upsert", error);
}

const getDropboxAccount = (userId) => selectTokenRow("dropbox_accounts", userId);

async function getValidDropboxToken(userId) {
  const load = async () => {
    const account = await getDropboxAccount(userId);
    if (!account) throw new HttpError(400, "Dropbox account not connected", "DROPBOX_NOT_CONNECTED");
    return account;
  };
  const first = await load();
  if (isTokenFresh(first)) return first.access_token;
  return withLock(`dropbox-refresh:${userId}`, async () => {
    for (let attempt = 0; attempt < 2; attempt++) {
      const account = await load();
      if (isTokenFresh(account)) return account.access_token;
      if (!account.refresh_token) throw reconnectError("Dropbox", "DROPBOX_REFRESH_EXPIRED");
      let refreshed;
      try {
        refreshed = await dropboxToken({
          grant_type: "refresh_token",
          refresh_token: account.refresh_token,
        });
      } catch (error) {
        if (
          error instanceof HttpError &&
          (error.code === "invalid_grant" || error.upstreamStatus === 400 || error.upstreamStatus === 401)
        ) {
          throw reconnectError("Dropbox", "DROPBOX_REFRESH_EXPIRED");
        }
        throw error;
      }
      if (!refreshed?.access_token) {
        throw new HttpError(502, "Dropbox returned an invalid token response", "DROPBOX_BAD_TOKEN_RESPONSE");
      }
      const applied = await updateTokensIfUnchanged(
        "dropbox_accounts",
        userId,
        account,
        buildDropboxTokenRow(refreshed)
      );
      if (applied) return refreshed.access_token;
    }
    throw new HttpError(409, "Dropbox account changed during token refresh, please retry", "DROPBOX_REFRESH_CONFLICT");
  });
}

function parseDropboxPath(value, { allowRoot = false } = {}) {
  const path = String(value ?? "").trim();
  if (allowRoot && (path === "" || path === "/")) return "";
  if (!path.startsWith("/") || path.length > 1000 || path.includes("..") || /[\u0000-\u001f]/.test(path)) {
    throw new HttpError(400, "Invalid Dropbox path", "INVALID_DROPBOX_PATH");
  }
  return path;
}

// ============================================================
// INSTAGRAM — HELPERS
// ============================================================
async function instagramGraphRequest(pathname, params = {}) {
  const query = new URLSearchParams(params).toString();
  let result;
  try {
    result = await fetchJson(
      `${INSTAGRAM_GRAPH_API}${pathname}${query ? `?${query}` : ""}`,
      {},
      20_000
    );
  } catch (error) {
    throw upstreamError("Instagram Graph", error);
  }
  const { response, data } = result;
  if (!response.ok) {
    const msg =
      data?.error?.message || `Instagram Graph error (HTTP ${response.status})`;
    throw new HttpError(
      upstreamStatus(response.status),
      msg,
      data?.error?.code ? String(data.error.code) : undefined
    );
  }
  return data;
}

async function saveInstagramTokens(userId, t, extra = {}) {
  const row = {
    user_id: userId,
    workspace_id: await workspaceIdForUser(userId),
    access_token: encryptSecret(t.access_token),
    access_expires_at: t.expires_in
      ? iso(Date.now() + Number(t.expires_in) * 1000)
      : null,
    updated_at: new Date().toISOString(),
    ...extra,
  };
  const { error } = await supabaseAdmin
    .from("instagram_accounts")
    .upsert(row, { onConflict: "workspace_id" });
  if (error) throw dbError("instagram_accounts upsert", error);
}

const getInstagramAccount = (userId) =>
  selectTokenRow("instagram_accounts", userId);

async function getValidInstagramToken(userId) {
  const account = await getInstagramAccount(userId);
  if (!account) {
    throw new HttpError(
      400,
      "Instagram account not connected",
      "INSTAGRAM_NOT_CONNECTED"
    );
  }
  if (!account.access_token) {
    throw reconnectError("Instagram", "INSTAGRAM_REFRESH_EXPIRED");
  }
  // SUAT : pas d'expiration → pas de refresh.
  return account;
}

// ============================================================
// ROUTEUR
// ============================================================
const routes = new Map();
function route(methods, pathname, handler, { auth = false } = {}) {
  for (const method of [].concat(methods)) {
    routes.set(`${method} ${pathname}`, { handler, auth });
  }
}

// ============================================================
// ROUTES — WORKSPACES
// ============================================================
async function workspaceMembership(workspaceId, userId) {
  const { data, error } = await supabaseAdmin
    .from("workspace_members")
    .select("workspace_id,user_id,role")
    .eq("workspace_id", workspaceId)
    .eq("user_id", userId)
    .maybeSingle();
  if (error) throw dbError("workspace_members.lookup", error);
  return data || null;
}

async function personalWorkspaceId(userId) {
  const { data, error } = await supabaseAdmin
    .from("workspaces")
    .select("id")
    .eq("owner_id", userId)
    .eq("kind", "personal")
    .maybeSingle();
  if (error) throw dbError("workspaces.personal", error);
  if (data?.id) return data.id;
  // Self-heal: the signup trigger may have been skipped (e.g. older accounts or a failed trigger).
  const { data: userData } = await supabaseAdmin.auth.admin.getUserById(userId);
  const u = userData?.user;
  const meta = u?.user_metadata || {};
  const name = (
    [meta.first_name, meta.last_name].filter(Boolean).join(" ").trim() ||
    String(u?.email || "").split("@")[0] ||
    "Personal workspace"
  ).slice(0, 80);
  const { error: insertError } = await supabaseAdmin
    .from("workspaces")
    .insert({ name, kind: "personal", owner_id: userId });
  if (insertError && insertError.code !== "23505") throw dbError("workspaces.personal.insert", insertError);
  const { data: created, error: createError } = await supabaseAdmin
    .from("workspaces")
    .select("id")
    .eq("owner_id", userId)
    .eq("kind", "personal")
    .maybeSingle();
  if (createError) throw dbError("workspaces.personal.create", createError);
  if (!created?.id) throw new HttpError(409, "Your personal workspace has not been initialized.", "PERSONAL_WORKSPACE_MISSING");
  await supabaseAdmin
    .from("workspace_members")
    .upsert({ workspace_id: created.id, user_id: userId, role: "Owner" }, { onConflict: "workspace_id,user_id", ignoreDuplicates: true });
  return created.id;
}

async function resolveWorkspaceIdForUser(userId, requestedId) {
  if (typeof requestedId === "string" && requestedId.trim()) {
    const membership = await workspaceMembership(requestedId.trim(), userId);
    if (!membership) throw new HttpError(403, "You are not a member of this workspace.", "WORKSPACE_FORBIDDEN");
    return membership.workspace_id;
  }
  return personalWorkspaceId(userId);
}

async function requireWorkspaceRole(workspaceId, userId, allowedRoles) {
  const membership = await workspaceMembership(workspaceId, userId);
  if (!membership) throw new HttpError(403, "You are not a member of this workspace.", "WORKSPACE_FORBIDDEN");
  if (!allowedRoles.includes(membership.role)) {
    throw new HttpError(403, "Your workspace role does not allow this action.", "WORKSPACE_ROLE_FORBIDDEN");
  }
  return membership;
}

async function writeWorkspaceActivity(workspaceId, actorId, action, entityType, entityId = null, metadata = {}) {
  try {
    const { error } = await supabaseAdmin.from("workspace_activity").insert({
      workspace_id: workspaceId,
      actor_id: actorId || null,
      action,
      entity_type: entityType,
      entity_id: entityId || null,
      metadata: metadata && typeof metadata === "object" ? metadata : {},
    });
    if (error) console.warn("[workspace.activity] Could not write activity:", error.message);
  } catch (error) {
    console.warn("[workspace.activity] Could not write activity:", error?.message || error);
  }
}

async function writeWorkspaceNotifications({
  workspaceId,
  actorId,
  type,
  entityType,
  entityId = null,
  message,
  recipientIds = [],
}) {
  const recipients = [...new Set((recipientIds || []).filter((id) => id && id !== actorId))];
  if (!recipients.length) return;
  const rows = recipients.map((recipientId) => ({
    workspace_id: workspaceId,
    recipient_id: recipientId,
    actor_id: actorId || null,
    notification_type: type,
    entity_type: entityType,
    entity_id: entityId || null,
    message: String(message || "Workspace update").slice(0, 240),
  }));
  try {
    const { error } = await supabaseAdmin.from("workspace_notifications").insert(rows);
    if (error) console.warn("[workspace.notifications] Could not write notifications:", error.message);
  } catch (error) {
    console.warn("[workspace.notifications] Could not write notifications:", error?.message || error);
  }
}

async function getWorkspaceProfileMap(userIds) {
  const ids = [...new Set((userIds || []).filter(Boolean))];
  const entries = await Promise.all(ids.map(async (id) => {
    try {
      const { data, error } = await supabaseAdmin.auth.admin.getUserById(id);
      if (error || !data?.user) return [id, { name: "Stone member", avatar_url: null }];
      const profile = data.user;
      const metadata = profile.user_metadata || {};
      const fullName = [metadata.first_name, metadata.last_name].filter(Boolean).join(" ").trim()
        || String(metadata.full_name || metadata.name || "").trim();
      return [id, {
        name: fullName || profile.email?.split("@")[0] || "Stone member",
        avatar_url: metadata.custom_avatar_url || metadata.avatar_url || metadata.picture || null,
      }];
    } catch {
      return [id, { name: "Stone member", avatar_url: null }];
    }
  }));
  return new Map(entries);
}


route("GET", "/api/workspaces", async ({ res, user }) => {
  const { data: memberships, error } = await supabaseAdmin
    .from("workspace_members")
    .select("workspace_id,role,joined_at")
    .eq("user_id", user.id)
    .order("joined_at", { ascending: true });
  if (error) throw dbError("workspace_members.list", error);
  const ids = (memberships || []).map((item) => item.workspace_id);
  if (!ids.length) {
    sendJson(res, 200, { success: true, workspaces: [] }, { "Cache-Control": "no-store" });
    return;
  }
  const { data: workspaces, error: workspaceError } = await supabaseAdmin
    .from("workspaces")
    .select("id,name,kind,owner_id,avatar_url,require_post_approval,created_at,updated_at")
    .in("id", ids)
    .order("created_at", { ascending: true });
  if (workspaceError) throw dbError("workspaces.list", workspaceError);

  const membersByWorkspace = {};
  // Pending invitations may target an existing Stone account. Resolve those
  // accounts once per request so the invitation list can show their real name
  // and profile photo without exposing user data outside the invited workspace.
  let pendingAuthProfilesPromise = null;
  const getPendingAuthProfiles = async () => {
    if (!pendingAuthProfilesPromise) {
      pendingAuthProfilesPromise = (async () => {
        const profiles = new Map();
        const perPage = 1000;
        let page = 1;
        try {
          while (true) {
            const { data, error } = await supabaseAdmin.auth.admin.listUsers({ page, perPage });
            if (error) throw error;
            const users = Array.isArray(data?.users) ? data.users : [];
            users.forEach((profile) => {
              const email = normalizeEmail(profile?.email);
              if (email) profiles.set(email, profile);
            });
            if (users.length < perPage) break;
            page += 1;
          }
        } catch (error) {
          console.warn("[Stone] Could not resolve profiles for pending workspace invitations:", error?.message || error);
        }
        return profiles;
      })();
    }
    return pendingAuthProfilesPromise;
  };

  await Promise.all((workspaces || []).map(async (workspace) => {
    const { data: rows, error: memberError } = await supabaseAdmin
      .from("workspace_members")
      .select("user_id,role,joined_at")
      .eq("workspace_id", workspace.id)
      .order("joined_at", { ascending: true });
    if (memberError) throw dbError("workspace_members.list members", memberError);
    const acceptedMembers = await Promise.all((rows || []).map(async (member) => {
      const result = await supabaseAdmin.auth.admin.getUserById(member.user_id);
      const profile = result?.data?.user;
      const metadata = profile?.user_metadata || {};
      const name = [metadata.first_name, metadata.last_name].filter(Boolean).join(" ").trim()
        || profile?.email?.split("@")[0]
        || "Stone member";
      return {
        id: member.user_id,
        name,
        email: profile?.email || null,
        avatar_url: metadata.custom_avatar_url || metadata.avatar_url || null,
        role: member.role,
        joined_at: member.joined_at,
      };
    }));
    const { data: pendingInvites, error: inviteError } = await supabaseAdmin
      .from("workspace_invitations")
      .select("id,allowed_emails,invitee_emails,role,email,created_at")
      .eq("workspace_id", workspace.id)
      .gt("expires_at", new Date().toISOString());
    if (inviteError) throw dbError("workspace_invitations.list", inviteError);
    const acceptedEmails = new Set(
      acceptedMembers.map((member) => normalizeEmail(member.email)).filter(Boolean)
    );
    const pendingEmailEntries = (pendingInvites || []).flatMap((invite) => {
      const emails = Array.isArray(invite.invitee_emails) && invite.invitee_emails.length
        ? invite.invitee_emails
        : Array.isArray(invite.allowed_emails) && invite.allowed_emails.length
          ? invite.allowed_emails
          : invite.email ? [invite.email] : [];
      return emails
        .filter((email) => !acceptedEmails.has(normalizeEmail(email)))
        .map((email) => ({ invite, email }));
    });
    const pendingProfiles = pendingEmailEntries.length
      ? await getPendingAuthProfiles()
      : new Map();
    const pendingMembers = pendingEmailEntries.map(({ invite, email }) => {
      const profile = pendingProfiles.get(normalizeEmail(email));
      const metadata = profile?.user_metadata || {};
      const profileName = [
        metadata.first_name,
        metadata.last_name,
      ].filter(Boolean).join(" ").trim()
        || String(metadata.full_name || metadata.name || "").trim();
      return {
        id: "pending-" + invite.id + "-" + (profile?.id || email),
        invitation_id: invite.id,
        name: profileName || email.split("@")[0].replace(/[._-]+/g, " "),
        email: profile?.email || email,
        avatar_url: metadata.custom_avatar_url || metadata.avatar_url || metadata.picture || null,
        role: invite.role,
        invited_at: invite.created_at || null,
        pending: true,
      };
    });
    membersByWorkspace[workspace.id] = [...acceptedMembers, ...pendingMembers];
  }));

  const roleById = new Map((memberships || []).map((item) => [item.workspace_id, item.role]));
  sendJson(res, 200, {
    success: true,
    workspaces: (workspaces || []).map((workspace) => ({
      ...workspace,
      role: roleById.get(workspace.id) || "Viewer",
      members: membersByWorkspace[workspace.id] || [],
    })),
  }, { "Cache-Control": "no-store, private" });
}, { auth: true });

route("POST", "/api/workspaces/presence", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "").trim();
  if (!workspaceId) throw new HttpError(400, "A workspace id is required.");

  const { data: workspace, error: workspaceError } = await supabaseAdmin
    .from("workspaces")
    .select("id,kind")
    .eq("id", workspaceId)
    .maybeSingle();
  if (workspaceError) throw dbError("workspaces.presence lookup", workspaceError);
  if (!workspace || workspace.kind !== "shared") {
    throw new HttpError(404, "Shared workspace not found.");
  }

  await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin", "Editor", "Viewer"]);

  const lastSeenAt = new Date().toISOString();
  const { error: upsertError } = await supabaseAdmin
    .from("workspace_presence")
    .upsert(
      { workspace_id: workspaceId, user_id: user.id, last_seen_at: lastSeenAt },
      { onConflict: "workspace_id,user_id" }
    );
  if (upsertError) throw dbError("workspace_presence.update", upsertError);

  // Consider a member online while their workspace session has checked in
  // during the last 75 seconds. The client refreshes this heartbeat every 20s.
  const onlineSince = new Date(Date.now() - 75_000).toISOString();
  const { data: onlineRows, error: onlineError } = await supabaseAdmin
    .from("workspace_presence")
    .select("user_id")
    .eq("workspace_id", workspaceId)
    .gte("last_seen_at", onlineSince);
  if (onlineError) throw dbError("workspace_presence.list", onlineError);

  sendJson(res, 200, {
    success: true,
    online_user_ids: [...new Set((onlineRows || []).map((row) => row.user_id))],
    server_time: lastSeenAt,
  }, { "Cache-Control": "no-store, private" });
}, { auth: true });

route("POST", "/api/workspaces/leave", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "").trim();
  if (!workspaceId) throw new HttpError(400, "A workspace id is required.");

  const membership = await workspaceMembership(workspaceId, user.id);
  if (!membership) {
    throw new HttpError(403, "You are not a member of this workspace.", "WORKSPACE_FORBIDDEN");
  }

  const { data: workspace, error: workspaceError } = await supabaseAdmin
    .from("workspaces")
    .select("id,kind,owner_id")
    .eq("id", workspaceId)
    .maybeSingle();
  if (workspaceError) throw dbError("workspaces.leave lookup", workspaceError);
  if (!workspace || workspace.kind !== "shared") {
    throw new HttpError(404, "Shared workspace not found.", "WORKSPACE_NOT_FOUND");
  }
  if (membership.role === "Owner" || workspace.owner_id === user.id) {
    throw new HttpError(
      403,
      "The workspace owner cannot leave before transferring ownership.",
      "WORKSPACE_OWNER_CANNOT_LEAVE"
    );
  }

  const { error: presenceError } = await supabaseAdmin
    .from("workspace_presence")
    .delete()
    .eq("workspace_id", workspaceId)
    .eq("user_id", user.id);
  if (presenceError) {
    console.warn("[workspaces.leave] Could not clear member presence:", presenceError.message);
  }

  const { data: removedMembership, error: removeError } = await supabaseAdmin
    .from("workspace_members")
    .delete()
    .eq("workspace_id", workspaceId)
    .eq("user_id", user.id)
    .select("workspace_id")
    .maybeSingle();
  if (removeError) throw dbError("workspace_members.leave", removeError);
  if (!removedMembership) {
    throw new HttpError(409, "Workspace membership was already removed.", "WORKSPACE_MEMBERSHIP_MISSING");
  }

  sendJson(res, 200, { success: true, workspace_id: workspaceId });
}, { auth: true });

route("DELETE", "/api/workspaces", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "").trim();
  if (!workspaceId) throw new HttpError(400, "A workspace id is required.");

  const { data: workspace, error: workspaceError } = await supabaseAdmin
    .from("workspaces")
    .select("id,kind,owner_id,avatar_url")
    .eq("id", workspaceId)
    .maybeSingle();
  if (workspaceError) throw dbError("workspaces.delete lookup", workspaceError);
  if (!workspace || workspace.kind !== "shared") {
    throw new HttpError(404, "Shared workspace not found.", "WORKSPACE_NOT_FOUND");
  }
  if (workspace.owner_id !== user.id) {
    throw new HttpError(403, "Only the workspace owner can delete this workspace.", "WORKSPACE_OWNER_REQUIRED");
  }

  // Remove the workspace row only after verifying its owner and kind. All
  // workspace-scoped records use ON DELETE CASCADE foreign keys.
  const { data: deleted, error: deleteError } = await supabaseAdmin
    .from("workspaces")
    .delete()
    .eq("id", workspaceId)
    .eq("owner_id", user.id)
    .eq("kind", "shared")
    .select("id")
    .maybeSingle();
  if (deleteError) throw dbError("workspaces.delete", deleteError);
  if (!deleted) throw new HttpError(409, "Workspace could not be deleted.", "WORKSPACE_DELETE_CONFLICT");

  const avatarPath = workspace.avatar_url
    ? extractAvatarStoragePath(workspace.avatar_url)
    : null;
  if (avatarPath?.startsWith(`workspaces/${workspaceId}/`)) {
    const { error: storageError } = await supabaseAdmin.storage.from(AVATAR_BUCKET).remove([avatarPath]);
    if (storageError) console.warn("[workspaces.delete] Could not remove workspace avatar:", storageError.message);
  }

  sendJson(res, 200, { success: true, workspace_id: workspaceId });
}, { auth: true });

route("POST", "/api/workspaces/shared", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const requestedName = String(body.name || "").trim();
  const name = (requestedName || (user.user_metadata?.first_name
    ? user.user_metadata.first_name + "'s workspace"
    : "Shared workspace")).slice(0, 80);

  const { data: workspace, error } = await supabaseAdmin
    .from("workspaces")
    .insert({ name, kind: "shared", owner_id: user.id, require_post_approval: true })
    .select("id,name,kind,owner_id,avatar_url,require_post_approval")
    .single();
  if (error) throw dbError("workspaces.shared create", error);

  const { error: memberError } = await supabaseAdmin
    .from("workspace_members")
    .insert({ workspace_id: workspace.id, user_id: user.id, role: "Owner" });
  if (memberError) {
    await supabaseAdmin.from("workspaces").delete().eq("id", workspace.id).eq("owner_id", user.id);
    throw dbError("workspace_members.owner create", memberError);
  }

  sendJson(res, 201, { success: true, workspace: { ...workspace, role: "Owner", members: [] }, created: true });
}, { auth: true });

route("PATCH", "/api/workspaces/rename", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "");
  const name = String(body.name || "").trim();
  if (!workspaceId || name.length < 1 || name.length > 80) {
    throw new HttpError(400, "A workspace and a name between 1 and 80 characters are required.");
  }
  await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin"]);
  const { data, error } = await supabaseAdmin
    .from("workspaces")
    .update({ name, updated_at: new Date().toISOString() })
    .eq("id", workspaceId)
    .select("id,name,kind,owner_id,avatar_url")
    .single();
  if (error) throw dbError("workspaces.rename", error);
  sendJson(res, 200, { success: true, workspace: data });
}, { auth: true });

route("GET", "/api/workspaces/activity", async ({ res, url, user }) => {
  const workspaceId = String(url.searchParams.get("workspace_id") || "").trim();
  if (!workspaceId) throw new HttpError(400, "A workspace id is required.");
  await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin", "Editor", "Viewer"]);
  const requestedLimit = Number(url.searchParams.get("limit") || 30);
  const limit = Number.isFinite(requestedLimit) ? Math.min(100, Math.max(1, Math.trunc(requestedLimit))) : 30;
  const { data, error } = await supabaseAdmin
    .from("workspace_activity")
    .select("id,actor_id,action,entity_type,entity_id,metadata,created_at")
    .eq("workspace_id", workspaceId)
    .order("created_at", { ascending: false })
    .limit(limit);
  if (error) throw dbError("workspace_activity.list", error);
  const profiles = await getWorkspaceProfileMap((data || []).map((item) => item.actor_id));
  sendJson(res, 200, {
    success: true,
    activity: (data || []).map((item) => ({
      ...item,
      actor_name: profiles.get(item.actor_id)?.name || "Stone",
      actor_avatar_url: profiles.get(item.actor_id)?.avatar_url || null,
    })),
  }, { "Cache-Control": "no-store, private" });
}, { auth: true });

route("GET", "/api/workspaces/notifications", async ({ res, url, user }) => {
  const workspaceId = String(url.searchParams.get("workspace_id") || "").trim();
  if (!workspaceId) throw new HttpError(400, "A workspace id is required.");
  await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin", "Editor", "Viewer"]);
  const { data, error } = await supabaseAdmin
    .from("workspace_notifications")
    .select("id,actor_id,notification_type,entity_type,entity_id,message,read_at,created_at")
    .eq("workspace_id", workspaceId)
    .eq("recipient_id", user.id)
    .order("created_at", { ascending: false })
    .limit(50);
  if (error) throw dbError("workspace_notifications.list", error);
  const profiles = await getWorkspaceProfileMap((data || []).map((item) => item.actor_id));
  sendJson(res, 200, {
    success: true,
    notifications: (data || []).map((item) => ({
      ...item,
      actor_name: profiles.get(item.actor_id)?.name || "Stone",
      actor_avatar_url: profiles.get(item.actor_id)?.avatar_url || null,
    })),
  }, { "Cache-Control": "no-store, private" });
}, { auth: true });

route("PATCH", "/api/workspaces/notifications/read", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "").trim();
  const notificationId = body.notification_id ? String(body.notification_id) : null;
  if (!workspaceId) throw new HttpError(400, "A workspace id is required.");
  await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin", "Editor", "Viewer"]);
  let query = supabaseAdmin.from("workspace_notifications")
    .update({ read_at: new Date().toISOString() })
    .eq("workspace_id", workspaceId)
    .eq("recipient_id", user.id)
    .is("read_at", null);
  if (notificationId) query = query.eq("id", notificationId);
  const { error } = await query;
  if (error) throw dbError("workspace_notifications.read", error);
  sendJson(res, 200, { success: true });
}, { auth: true });

route("PATCH", "/api/workspaces/settings", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "").trim();
  if (!workspaceId || typeof body.require_post_approval !== "boolean") {
    throw new HttpError(400, "A workspace and a valid approval setting are required.");
  }
  await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin"]);
  const { data, error } = await supabaseAdmin
    .from("workspaces")
    .update({ require_post_approval: body.require_post_approval, updated_at: new Date().toISOString() })
    .eq("id", workspaceId)
    .select("id,require_post_approval")
    .maybeSingle();
  if (error) throw dbError("workspaces.settings.update", error);
  if (!data) throw new HttpError(404, "Workspace not found.", "WORKSPACE_NOT_FOUND");
  await writeWorkspaceActivity(workspaceId, user.id, "workspace_approval_setting_updated", "workspace", workspaceId, {
    require_post_approval: data.require_post_approval,
  });
  sendJson(res, 200, { success: true, require_post_approval: data.require_post_approval });
}, { auth: true });

route("POST", "/api/workspaces/avatar", async ({ req, res, user }) => {
  enforce(limiterAccount, `workspace-avatar:${user.id}`);
  let upload;
  try {
    upload = await parseMultipart(req, { fileField: "avatar", maxSize: MAX_AVATAR_SIZE });
  } catch (error) {
    if (error?.code === "FILE_TOO_LARGE") throw new HttpError(400, "Avatar is too large. Maximum size is 2 MB.");
    if (error?.code === "NO_FILE") throw new HttpError(400, "No 'avatar' file was provided.");
    throw new HttpError(400, "Could not read the uploaded team photo.");
  }

  const workspaceId = String(upload.fields?.workspace_id || "").trim();
  if (!workspaceId) throw new HttpError(400, "A workspace id is required.");
  await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin"]);

  const sniffedType = sniffImageType(upload.buffer);
  if (!sniffedType || !ALLOWED_AVATAR_TYPES.includes(sniffedType)) {
    throw new HttpError(400, "Unsupported image format. Use PNG, JPEG, WebP or GIF.");
  }

  const { data: currentWorkspace, error: currentError } = await supabaseAdmin
    .from("workspaces")
    .select("id,avatar_url")
    .eq("id", workspaceId)
    .maybeSingle();
  if (currentError) throw dbError("workspaces.avatar.lookup", currentError);
  if (!currentWorkspace) throw new HttpError(404, "Workspace not found.");

  const storagePath = `workspaces/${workspaceId}/${crypto.randomUUID()}.${AVATAR_EXTENSIONS[sniffedType]}`;
  const { error: storageError } = await supabaseAdmin.storage
    .from(AVATAR_BUCKET)
    .upload(storagePath, upload.buffer, {
      contentType: sniffedType,
      cacheControl: "31536000",
      upsert: false,
    });
  if (storageError) throw storageError;

  const { data: publicUrlData } = supabaseAdmin.storage.from(AVATAR_BUCKET).getPublicUrl(storagePath);
  const avatarUrl = publicUrlData.publicUrl;
  const { data: updatedWorkspace, error: updateError } = await supabaseAdmin
    .from("workspaces")
    .update({ avatar_url: avatarUrl, updated_at: new Date().toISOString() })
    .eq("id", workspaceId)
    .select("id,avatar_url")
    .maybeSingle();

  if (updateError || !updatedWorkspace) {
    await supabaseAdmin.storage.from(AVATAR_BUCKET).remove([storagePath]).catch(() => {});
    if (updateError) throw dbError("workspaces.avatar.update", updateError);
    throw new HttpError(404, "Workspace not found.");
  }

  const previousPath = currentWorkspace.avatar_url
    ? extractAvatarStoragePath(currentWorkspace.avatar_url)
    : null;
  if (previousPath?.startsWith(`workspaces/${workspaceId}/`) && previousPath !== storagePath) {
    const { error: cleanupError } = await supabaseAdmin.storage.from(AVATAR_BUCKET).remove([previousPath]);
    if (cleanupError) console.warn("[workspaces.avatar] Could not remove previous team photo:", cleanupError.message);
  }

  sendJson(res, 200, { success: true, workspace_id: workspaceId, avatar_url: avatarUrl });
}, { auth: true });

route("DELETE", "/api/workspaces/members", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "").trim();
  const memberId = String(body.member_id || "").trim();
  if (!workspaceId || !memberId) throw new HttpError(400, "A workspace and member are required.");
  const actor = await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin"]);
  if (memberId === user.id) throw new HttpError(400, "Use Leave workspace to remove yourself.", "WORKSPACE_SELF_REMOVE_UNSUPPORTED");

  const { data: workspace, error: workspaceError } = await supabaseAdmin
    .from("workspaces").select("id,owner_id").eq("id", workspaceId).maybeSingle();
  if (workspaceError) throw dbError("workspaces.members.remove workspace", workspaceError);
  if (!workspace) throw new HttpError(404, "Workspace not found.", "WORKSPACE_NOT_FOUND");

  const { data: target, error: targetError } = await supabaseAdmin
    .from("workspace_members")
    .select("user_id,role")
    .eq("workspace_id", workspaceId)
    .eq("user_id", memberId)
    .maybeSingle();
  if (targetError) throw dbError("workspace_members.remove lookup", targetError);
  if (!target || target.user_id === workspace.owner_id || target.role === "Owner") {
    throw new HttpError(403, "The workspace owner cannot be removed.", "WORKSPACE_OWNER_PROTECTED");
  }
  if (actor.role === "Admin" && target.role === "Admin") {
    throw new HttpError(403, "Admins can remove Editors and Viewers only.", "WORKSPACE_ROLE_FORBIDDEN");
  }

  const { data: removed, error: removeError } = await supabaseAdmin
    .from("workspace_members")
    .delete()
    .eq("workspace_id", workspaceId)
    .eq("user_id", memberId)
    .select("user_id,role")
    .maybeSingle();
  if (removeError) throw dbError("workspace_members.remove", removeError);
  if (!removed) throw new HttpError(404, "Workspace member not found.", "WORKSPACE_MEMBER_NOT_FOUND");

  const { error: presenceError } = await supabaseAdmin
    .from("workspace_presence").delete().eq("workspace_id", workspaceId).eq("user_id", memberId);
  if (presenceError) console.warn("[workspaces.members.remove] Could not clear presence:", presenceError.message);

  await writeWorkspaceActivity(workspaceId, user.id, "workspace_member_removed", "member", memberId, {
    role: removed.role,
  });
  sendJson(res, 200, { success: true, member_id: memberId });
}, { auth: true });

route("DELETE", "/api/workspaces/invitations", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "").trim();
  const invitationId = String(body.invitation_id || "").trim();
  if (!workspaceId || !invitationId) throw new HttpError(400, "A workspace and invitation are required.");
  const actor = await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin"]);
  const { data: invitation, error: lookupError } = await supabaseAdmin
    .from("workspace_invitations")
    .select("id,role")
    .eq("id", invitationId)
    .eq("workspace_id", workspaceId)
    .is("accepted_at", null)
    .maybeSingle();
  if (lookupError) throw dbError("workspace_invitations.revoke lookup", lookupError);
  if (!invitation) throw new HttpError(404, "Pending invitation not found.", "WORKSPACE_INVITATION_NOT_FOUND");
  if (actor.role === "Admin" && invitation.role === "Admin") {
    throw new HttpError(403, "Admins cannot revoke Admin invitations.", "WORKSPACE_ROLE_FORBIDDEN");
  }
  const { data, error } = await supabaseAdmin
    .from("workspace_invitations")
    .delete()
    .eq("id", invitationId)
    .eq("workspace_id", workspaceId)
    .is("accepted_at", null)
    .select("id,role")
    .maybeSingle();
  if (error) throw dbError("workspace_invitations.revoke", error);
  if (!data) throw new HttpError(404, "Pending invitation not found.", "WORKSPACE_INVITATION_NOT_FOUND");
  await writeWorkspaceActivity(workspaceId, user.id, "workspace_invitation_revoked", "invitation", data.id, {
    role: data.role,
  });
  sendJson(res, 200, { success: true, invitation_id: data.id });
}, { auth: true });

route("POST", "/api/workspaces/transfer-ownership", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "").trim();
  const newOwnerId = String(body.new_owner_id || "").trim();
  if (!workspaceId || !newOwnerId || newOwnerId === user.id) {
    throw new HttpError(400, "A workspace and a different existing member are required.");
  }
  await requireWorkspaceRole(workspaceId, user.id, ["Owner"]);
  const { data: workspace, error: workspaceError } = await supabaseAdmin
    .from("workspaces").select("id,owner_id,name").eq("id", workspaceId).maybeSingle();
  if (workspaceError) throw dbError("workspaces.transfer lookup", workspaceError);
  if (!workspace || workspace.owner_id !== user.id) {
    throw new HttpError(403, "Only the current workspace owner can transfer ownership.", "WORKSPACE_OWNER_REQUIRED");
  }
  const { data: target, error: targetError } = await supabaseAdmin
    .from("workspace_members")
    .select("user_id,role")
    .eq("workspace_id", workspaceId)
    .eq("user_id", newOwnerId)
    .maybeSingle();
  if (targetError) throw dbError("workspace_members.transfer lookup", targetError);
  if (!target || target.role === "Owner") {
    throw new HttpError(400, "The new owner must be an existing workspace member.", "WORKSPACE_TRANSFER_TARGET_INVALID");
  }

  const { error: targetUpdateError } = await supabaseAdmin
    .from("workspace_members").update({ role: "Owner" })
    .eq("workspace_id", workspaceId).eq("user_id", newOwnerId);
  if (targetUpdateError) throw dbError("workspace_members.transfer target", targetUpdateError);

  const { error: actorUpdateError } = await supabaseAdmin
    .from("workspace_members").update({ role: "Admin" })
    .eq("workspace_id", workspaceId).eq("user_id", user.id);
  if (actorUpdateError) {
    await supabaseAdmin.from("workspace_members").update({ role: target.role })
      .eq("workspace_id", workspaceId).eq("user_id", newOwnerId);
    throw dbError("workspace_members.transfer previous owner", actorUpdateError);
  }

  const { error: workspaceUpdateError } = await supabaseAdmin
    .from("workspaces").update({ owner_id: newOwnerId, updated_at: new Date().toISOString() })
    .eq("id", workspaceId).eq("owner_id", user.id);
  if (workspaceUpdateError) {
    await supabaseAdmin.from("workspace_members").update({ role: "Owner" })
      .eq("workspace_id", workspaceId).eq("user_id", user.id);
    await supabaseAdmin.from("workspace_members").update({ role: target.role })
      .eq("workspace_id", workspaceId).eq("user_id", newOwnerId);
    throw dbError("workspaces.transfer update", workspaceUpdateError);
  }

  await writeWorkspaceActivity(workspaceId, user.id, "workspace_ownership_transferred", "workspace", workspaceId, {
    previous_owner_id: user.id,
    new_owner_id: newOwnerId,
  });
  await writeWorkspaceNotifications({
    workspaceId,
    actorId: user.id,
    type: "workspace_ownership_transferred",
    entityType: "workspace",
    entityId: workspaceId,
    message: "You are now the workspace owner.",
    recipientIds: [newOwnerId],
  });
  sendJson(res, 200, { success: true, workspace_id: workspaceId, owner_id: newOwnerId });
}, { auth: true });

route("PATCH", "/api/workspaces/members/role", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "");
  const memberId = String(body.member_id || "");
  const role = String(body.role || "");
  if (!workspaceId || !memberId || !["Admin", "Editor", "Viewer"].includes(role)) {
    throw new HttpError(400, "A workspace, member and valid role are required.");
  }
  const actor = await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin"]);
  const { data: target, error: targetError } = await supabaseAdmin
    .from("workspace_members")
    .select("user_id,role")
    .eq("workspace_id", workspaceId)
    .eq("user_id", memberId)
    .maybeSingle();
  if (targetError) throw dbError("workspace_members.role lookup", targetError);
  if (!target || target.role === "Owner") throw new HttpError(403, "The workspace owner role cannot be changed.", "WORKSPACE_OWNER_PROTECTED");
  if (actor.role === "Admin" && (target.role === "Admin" || role === "Admin")) {
    throw new HttpError(403, "Admins can manage Editors and Viewers only.", "WORKSPACE_ROLE_FORBIDDEN");
  }
  const { error } = await supabaseAdmin
    .from("workspace_members")
    .update({ role })
    .eq("workspace_id", workspaceId)
    .eq("user_id", memberId);
  if (error) throw dbError("workspace_members.role update", error);
  await writeWorkspaceActivity(workspaceId, user.id, "workspace_member_role_updated", "member", memberId, { role });
  await writeWorkspaceNotifications({
    workspaceId,
    actorId: user.id,
    type: "workspace_role_updated",
    entityType: "member",
    entityId: memberId,
    message: "Your workspace role has been updated.",
    recipientIds: [memberId],
  });
  sendJson(res, 200, { success: true, member_id: memberId, role });
}, { auth: true });

route("PATCH", "/api/workspaces/invitations/role", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "");
  const invitationId = String(body.invitation_id || "");
  const role = String(body.role || "");
  if (!workspaceId || !invitationId || !["Admin", "Editor", "Viewer"].includes(role)) {
    throw new HttpError(400, "A workspace, invitation and valid role are required.");
  }
  const actor = await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin"]);
  if (actor.role === "Admin" && role === "Admin") {
    throw new HttpError(403, "Admins cannot grant the Admin role.", "WORKSPACE_ROLE_FORBIDDEN");
  }
  const { data, error } = await supabaseAdmin
    .from("workspace_invitations")
    .update({ role })
    .eq("id", invitationId)
    .eq("workspace_id", workspaceId)
    .is("accepted_at", null)
    .select("id,role")
    .maybeSingle();
  if (error) throw dbError("workspace_invitations.role update", error);
  if (!data) throw new HttpError(404, "Pending invitation not found.", "WORKSPACE_INVITATION_NOT_FOUND");
  await writeWorkspaceActivity(workspaceId, user.id, "workspace_invitation_role_updated", "invitation", data.id, { role: data.role });
  sendJson(res, 200, { success: true, invitation_id: data.id, role: data.role });
}, { auth: true });

route("GET", "/api/workspaces/invitations/incoming", async ({ res, user }) => {
  const email = normalizeEmail(user.email);
  const now = new Date().toISOString();
  const [byInvitee, byAllowed, byLegacy] = await Promise.all([
    supabaseAdmin.from("workspace_invitations")
      .select("id,workspace_id,invitee_emails,allowed_emails,email,role,expires_at,invited_by,accepted_at")
      .contains("invitee_emails", [email]).is("accepted_at", null).gt("expires_at", now),
    supabaseAdmin.from("workspace_invitations")
      .select("id,workspace_id,invitee_emails,allowed_emails,email,role,expires_at,invited_by,accepted_at")
      .contains("allowed_emails", [email]).is("accepted_at", null).gt("expires_at", now),
    supabaseAdmin.from("workspace_invitations")
      .select("id,workspace_id,invitee_emails,allowed_emails,email,role,expires_at,invited_by,accepted_at")
      .eq("email", email).is("accepted_at", null).gt("expires_at", now),
  ]);
  for (const result of [byInvitee, byAllowed, byLegacy]) {
    if (result.error) throw dbError("workspace_invitations.incoming", result.error);
  }
  const unique = new Map();
  for (const row of [...(byInvitee.data || []), ...(byAllowed.data || []), ...(byLegacy.data || [])]) unique.set(row.id, row);
  const rows = [...unique.values()];
  if (!rows.length) {
    sendJson(res, 200, { success: true, invitations: [] }, { "Cache-Control": "no-store, private" });
    return;
  }
  const workspaceIds = [...new Set(rows.map((row) => row.workspace_id))];
  const { data: workspaces, error: workspaceError } = await supabaseAdmin
    .from("workspaces").select("id,name").in("id", workspaceIds);
  if (workspaceError) throw dbError("workspaces.incoming invitations", workspaceError);
  const workspaceById = new Map((workspaces || []).map((workspace) => [workspace.id, workspace]));
  const { data: memberships, error: membershipError } = await supabaseAdmin
    .from("workspace_members").select("workspace_id").eq("user_id", user.id).in("workspace_id", workspaceIds);
  if (membershipError) throw dbError("workspace_members.incoming invitations", membershipError);
  const joined = new Set((memberships || []).map((item) => item.workspace_id));
  const invitations = await Promise.all(rows.filter((row) => !joined.has(row.workspace_id)).map(async (row) => {
    const inviterResult = await supabaseAdmin.auth.admin.getUserById(row.invited_by);
    const inviter = inviterResult?.data?.user;
    const metadata = inviter?.user_metadata || {};
    const inviterName = [metadata.first_name, metadata.last_name].filter(Boolean).join(" ").trim()
      || inviter?.email?.split("@")[0] || "Stone member";
    return {
      id: row.id,
      workspace_id: row.workspace_id,
      workspace_name: workspaceById.get(row.workspace_id)?.name || "Workspace",
      inviter_name: inviterName,
      inviter_email: inviter?.email || null,
      role: row.role,
      expires_at: row.expires_at,
    };
  }));
  sendJson(res, 200, { success: true, invitations }, { "Cache-Control": "no-store, private" });
}, { auth: true });

route("POST", "/api/workspaces/invitations/decline", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const invitationId = String(body.invitation_id || "").trim();
  if (!invitationId) throw new HttpError(400, "An invitation is required.");

  const { data: invitation, error } = await supabaseAdmin
    .from("workspace_invitations")
    .select("id,workspace_id,email,allowed_emails,invitee_emails,expires_at,accepted_at")
    .eq("id", invitationId)
    .maybeSingle();
  if (error) throw dbError("workspace_invitations.decline lookup", error);
  if (!invitation || invitation.accepted_at || new Date(invitation.expires_at).getTime() <= Date.now()) {
    throw new HttpError(404, "This invitation is no longer available.", "WORKSPACE_INVITATION_NOT_FOUND");
  }

  const email = normalizeEmail(user.email);
  const inviteeEmails = Array.isArray(invitation.invitee_emails) ? invitation.invitee_emails : [];
  const allowedEmails = Array.isArray(invitation.allowed_emails) ? invitation.allowed_emails : [];
  const legacyEmail = invitation.email ? normalizeEmail(invitation.email) : "";
  const isRecipient = [...inviteeEmails, ...allowedEmails].some((value) => normalizeEmail(value) === email)
    || legacyEmail === email;
  if (!isRecipient) {
    throw new HttpError(403, "This invitation was not sent to your account.", "WORKSPACE_INVITATION_EMAIL_MISMATCH");
  }

  const membership = await workspaceMembership(invitation.workspace_id, user.id);
  if (membership) {
    throw new HttpError(409, "You are already a member of this workspace.", "WORKSPACE_ALREADY_MEMBER");
  }

  const { data: declined, error: declineError } = await supabaseAdmin
    .from("workspace_invitations")
    .update({
      invitee_emails: inviteeEmails.filter((value) => normalizeEmail(value) !== email),
      allowed_emails: allowedEmails.filter((value) => normalizeEmail(value) !== email),
      ...(legacyEmail === email ? { email: null } : {}),
    })
    .eq("id", invitationId)
    .is("accepted_at", null)
    .select("id")
    .maybeSingle();
  if (declineError) throw dbError("workspace_invitations.decline update", declineError);
  if (!declined) {
    throw new HttpError(409, "This invitation has already been handled.", "WORKSPACE_INVITATION_ALREADY_HANDLED");
  }

  sendJson(res, 200, { success: true, invitation_id: invitationId });
}, { auth: true });

route("POST", "/api/workspaces/invitations/accept-incoming", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const invitationId = String(body.invitation_id || "").trim();
  if (!invitationId) throw new HttpError(400, "An invitation is required.");
  const { data: invitation, error } = await supabaseAdmin
    .from("workspace_invitations")
    .select("id,workspace_id,email,allowed_emails,invitee_emails,role,expires_at,accepted_at,invited_by")
    .eq("id", invitationId).maybeSingle();
  if (error) throw dbError("workspace_invitations.incoming accept lookup", error);
  if (!invitation || invitation.accepted_at || new Date(invitation.expires_at).getTime() <= Date.now()) {
    throw new HttpError(404, "This invitation is no longer available.", "WORKSPACE_INVITATION_NOT_FOUND");
  }
  const email = normalizeEmail(user.email);
  const invitedEmails = [
    ...(Array.isArray(invitation.invitee_emails) ? invitation.invitee_emails : []),
    ...(Array.isArray(invitation.allowed_emails) ? invitation.allowed_emails : []),
    ...(invitation.email ? [invitation.email] : []),
  ].map(normalizeEmail);
  if (!invitedEmails.includes(email)) {
    throw new HttpError(403, "This invitation was sent to a different email address.", "WORKSPACE_INVITATION_EMAIL_MISMATCH");
  }
  const { error: memberError } = await supabaseAdmin.from("workspace_members").insert({
    workspace_id: invitation.workspace_id,
    user_id: user.id,
    role: invitation.role,
    invited_by: invitation.invited_by,
  });
  if (memberError && memberError.code !== "23505") throw dbError("workspace_members.accept incoming", memberError);
  if (!memberError) {
    await writeWorkspaceActivity(invitation.workspace_id, user.id, "workspace_member_joined", "member", user.id, {
      role: invitation.role,
    });
    const { data: teammates, error: teammatesError } = await supabaseAdmin
      .from("workspace_members").select("user_id").eq("workspace_id", invitation.workspace_id).neq("user_id", user.id);
    if (teammatesError) throw dbError("workspace_members.new member notifications", teammatesError);
    await writeWorkspaceNotifications({
      workspaceId: invitation.workspace_id,
      actorId: user.id,
      type: "workspace_member_joined",
      entityType: "member",
      entityId: user.id,
      message: "A new member joined your workspace.",
      recipientIds: (teammates || []).map((member) => member.user_id),
    });
  }
  sendJson(res, 200, { success: true, workspace_id: invitation.workspace_id, role: invitation.role });
}, { auth: true });

route("POST", "/api/workspaces/invitations", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const workspaceId = String(body.workspace_id || "").trim();
  const emails = Array.isArray(body.emails)
    ? [...new Set(body.emails.map((value) => normalizeEmail(value)).filter((value) => EMAIL_REGEX.test(value)))].slice(0, 20)
    : [];
  const role = ["Admin", "Editor", "Viewer"].includes(body.role) ? body.role : "Editor";
  const access = body.access === "anyone" ? "anyone" : "invited";
  if (!workspaceId || !emails.length) throw new HttpError(400, "A workspace and at least one valid email address are required.");
  await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin"]);

  const { data: workspace, error: workspaceError } = await supabaseAdmin
    .from("workspaces").select("id,name").eq("id", workspaceId).single();
  if (workspaceError || !workspace) throw dbError("workspaces.invitation lookup", workspaceError);

  // Compare against real workspace members, including existing Stone accounts.
  const { data: memberRows, error: membersError } = await supabaseAdmin
    .from("workspace_members")
    .select("user_id")
    .eq("workspace_id", workspaceId);
  if (membersError) throw dbError("workspace_members.invitation duplicate lookup", membersError);

  const memberEmails = new Set();
  await Promise.all((memberRows || []).map(async (member) => {
    const result = await supabaseAdmin.auth.admin.getUserById(member.user_id);
    if (result.error) throw dbError("workspace member profile lookup", result.error);
    const memberEmail = normalizeEmail(result.data?.user?.email);
    if (memberEmail) memberEmails.add(memberEmail);
  }));

  // Pending email recipients are checked separately so a second invite does
  // not create a new token or duplicate activity-log entry.
  const now = new Date().toISOString();
  const { data: pendingRows, error: pendingError } = await supabaseAdmin
    .from("workspace_invitations")
    .select("email,allowed_emails,invitee_emails")
    .eq("workspace_id", workspaceId)
    .is("accepted_at", null)
    .gt("expires_at", now);
  if (pendingError) throw dbError("workspace_invitations.duplicate lookup", pendingError);

  const pendingEmails = new Set();
  (pendingRows || []).forEach((row) => {
    const addresses = [
      ...(Array.isArray(row.invitee_emails) ? row.invitee_emails : []),
      ...(Array.isArray(row.allowed_emails) ? row.allowed_emails : []),
      ...(row.email ? [row.email] : []),
    ];
    addresses.forEach((value) => {
      const normalized = normalizeEmail(value);
      if (normalized) pendingEmails.add(normalized);
    });
  });

  const results = emails.map((email) => ({
    email,
    status: memberEmails.has(email)
      ? "already_member"
      : pendingEmails.has(email)
        ? "already_invited"
        : "invited",
  }));
  const newEmails = results.filter((item) => item.status === "invited").map((item) => item.email);

  if (!newEmails.length) {
    sendJson(res, 200, {
      success: true,
      workspace,
      invite_url: null,
      invitations: [],
      results,
    }, { "Cache-Control": "no-store, private" });
    return;
  }

  const token = crypto.randomBytes(32).toString("base64url");
  const { data, error } = await supabaseAdmin
    .from("workspace_invitations")
    .insert({
      workspace_id: workspaceId,
      email: null,
      allowed_emails: access === "invited" ? newEmails : [],
      invitee_emails: newEmails,
      role,
      token_hash: sha256(token),
      invited_by: user.id,
      expires_at: iso(Date.now() + 7 * 24 * 60 * 60 * 1000),
    })
    .select("id,role,expires_at")
    .single();
  if (error) throw dbError("workspace_invitations.create", error);

  const inviteUrl = APP_URL + "/#/invite?token=" + encodeURIComponent(token);
  const invitations = [{ ...data, invite_url: inviteUrl }];
  await writeWorkspaceActivity(workspaceId, user.id, "workspace_invitations_sent", "invitation", data.id, {
    role,
    invitee_count: newEmails.length,
  });
  sendJson(res, 201, {
    success: true,
    workspace,
    invite_url: inviteUrl,
    invitations,
    results,
  });
}, { auth: true });

route("POST", "/api/workspaces/invitations/accept", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const token = String(body.token || "").trim();
  if (!token || token.length > 256) throw new HttpError(400, "A valid invitation token is required.");
  const { data: invitation, error } = await supabaseAdmin
    .from("workspace_invitations")
    .select("id,workspace_id,email,allowed_emails,role,expires_at,accepted_at,invited_by")
    .eq("token_hash", sha256(token))
    .maybeSingle();
  if (error) throw dbError("workspace_invitations.lookup", error);
  // A workspace invitation link is reusable by every authorized invitee.
  // Membership uniqueness prevents the same account from being added twice.
  if (!invitation || new Date(invitation.expires_at).getTime() <= Date.now()) {
    throw new HttpError(400, "This invitation is invalid or expired.", "WORKSPACE_INVITATION_INVALID");
  }
  const allowedEmails = Array.isArray(invitation.allowed_emails)
    ? invitation.allowed_emails.map(normalizeEmail)
    : invitation.email ? [normalizeEmail(invitation.email)] : [];
  if (allowedEmails.length && !allowedEmails.includes(normalizeEmail(user.email))) {
    throw new HttpError(403, "This invitation was sent to a different email address.", "WORKSPACE_INVITATION_EMAIL_MISMATCH");
  }
  const { error: memberError } = await supabaseAdmin
    .from("workspace_members")
    .insert({
      workspace_id: invitation.workspace_id,
      user_id: user.id,
      role: invitation.role,
      invited_by: invitation.invited_by,
    });
  if (memberError && memberError.code !== "23505") {
    throw dbError("workspace_members.accept", memberError);
  }
  if (!memberError) {
    await writeWorkspaceActivity(invitation.workspace_id, user.id, "workspace_member_joined", "member", user.id, {
      role: invitation.role,
    });
    const { data: teammates, error: teammatesError } = await supabaseAdmin
      .from("workspace_members").select("user_id").eq("workspace_id", invitation.workspace_id).neq("user_id", user.id);
    if (teammatesError) throw dbError("workspace_members.new member notifications", teammatesError);
    await writeWorkspaceNotifications({
      workspaceId: invitation.workspace_id,
      actorId: user.id,
      type: "workspace_member_joined",
      entityType: "member",
      entityId: user.id,
      message: "A new member joined your workspace.",
      recipientIds: (teammates || []).map((member) => member.user_id),
    });
  }
  sendJson(res, 200, { success: true, workspace_id: invitation.workspace_id, role: memberError?.code === "23505" ? "Existing member" : invitation.role });
}, { auth: true });

// ============================================================
// ROUTES — HEALTH
// ============================================================
route("GET", "/api/health", ({ res }) => {
  sendJson(res, 200, {
    success: true,
    server: "Stone",
    supabase: true,
    stripe: Boolean(stripe),
    tiktok: tiktokEnabled ? { enabled: true, ...tiktokCapabilities() } : { enabled: false },
    pinterest: pinterestUsable,
    youtube: youtubeEnabled,
    googledrive: gdriveEnabled,
    googlephotos: gphotosEnabled,
    canva: canvaEnabled,
    dropbox: dropboxEnabled,
    instagram: instagramEnabled,
    threads: threadsEnabled,
    tags: true,
    groups: true,
    saved_replies: true,
    posts: true,
  });
});

// ============================================================
// ROUTES — AUTH
// ============================================================
route("POST", "/api/auth/signup", async ({ req, res }) => {
  const body = await getJsonBody(req);
  const email = normalizeEmail(body.email);
  const password = String(body.password || "");
  const firstName = String(body.firstName ?? body.first_name ?? "").trim();
  const lastName = String(body.lastName ?? body.last_name ?? "").trim();
  if (!email || !password) throw new HttpError(400, "Email and password are required");
  if (email.length > 254 || !EMAIL_REGEX.test(email)) throw new HttpError(400, "Invalid email address");
  if (password.length < 8) throw new HttpError(400, "Password must contain at least 8 characters");
  if (password.length > 128) throw new HttpError(400, "Password must contain at most 128 characters");
  enforce(limiterAccount, `signup:${email}`);
  const { data, error } = await supabase.auth.signUp({
    email,
    password,
    options: {
      data: { first_name: firstName.slice(0, 100), last_name: lastName.slice(0, 100) },
    },
  });
  if (error) throw new HttpError(error.status === 429 ? 429 : 400, error.message);
  sendJson(res, 201, {
    success: true,
    user: data.user ? formatUser(data.user) : null,
    session: sessionPayload(data.session),
    mfa_enabled: false,
    mfa_required: false,
    aal: data.session ? getTokenAal(data.session.access_token) : null,
    message: data.session
      ? "Account created successfully"
      : "Account created. Check your email to confirm your account.",
  });
});

route("POST", "/api/auth/login", async ({ req, res }) => {
  const body = await getJsonBody(req);
  const email = typeof body.email === "string" ? normalizeEmail(body.email) : "";
  const password = typeof body.password === "string" ? body.password : "";
  if (!email || email.length > 254 || !EMAIL_REGEX.test(email) || !password || password.length > 128) {
    throw new HttpError(400, "Email and password are required");
  }
  const attemptKey = authAttemptKey("email", email, getClientIp(req));
  await checkAuthAttemptLimit(attemptKey);
  const { data, error } = await supabase.auth.signInWithPassword({ email, password });
  if (error) {
    if (error.status === 429) {
      throw authAttemptRateLimitError(60);
    }
    if (error.status >= 500) throw dbError("auth.signInWithPassword", error);
    if (error.code === "email_not_confirmed" || String(error.message || "").toLowerCase().includes("not confirmed")) {
      throw new HttpError(403, "Please verify your email address before signing in. Check your inbox for the confirmation link.", "EMAIL_NOT_CONFIRMED");
    }
    await recordAuthAttemptFailure(attemptKey);
    throw new HttpError(401, "Invalid email or password", "INVALID_CREDENTIALS");
  }
  await resetAuthAttemptFailures(attemptKey);
  const hasVerifiedMfa = userHasVerifiedMfa(data.user);
  const sessionAal = data.session ? getTokenAal(data.session.access_token) : null;
  const mfaRequired = hasVerifiedMfa && sessionAal === "aal1";
  sendJson(res, 200, {
    success: true,
    user: data.user ? formatUser(data.user) : null,
    session: sessionPayload(data.session),
    mfa_enabled: hasVerifiedMfa,
    mfa_required: mfaRequired,
    aal: sessionAal,
  });
});

route("POST", "/api/auth/check-verification", async ({ req, res }) => {
  const body = await getJsonBody(req);
  const email = normalizeEmail(body.email);
  const password = String(body.password || "");
  if (!email || !password) throw new HttpError(400, "Email and password are required");
  enforce(limiterAccount, `login:${email}`);
  const { data, error } = await supabase.auth.signInWithPassword({ email, password });
  if (error) {
    const notConfirmed =
      error.code === "email_not_confirmed" ||
      error.message.toLowerCase().includes("not confirmed");
    if (notConfirmed) {
      sendJson(res, 200, { success: true, verified: false });
      return;
    }
    throw new HttpError(401, "Invalid login credentials", "INVALID_CREDENTIALS");
  }
  const hasVerifiedMfa = userHasVerifiedMfa(data.user);
  const sessionAal = data.session ? getTokenAal(data.session.access_token) : null;
  sendJson(res, 200, {
    success: true,
    verified: Boolean(data.user?.email_confirmed_at),
    // Cette route vérifie l'adresse email ; elle ne doit pas ouvrir une session persistante.
    session: data.session ? { access_token: data.session.access_token } : null,
    mfa_enabled: hasVerifiedMfa,
    mfa_required: hasVerifiedMfa && sessionAal === "aal1",
    aal: sessionAal,
  });
});

route("POST", "/api/auth/forgot-password", async ({ req, res, requestId }) => {
  const body = await getJsonBody(req);
  const email = normalizeEmail(body.email);
  if (!email || email.length > 254 || !EMAIL_REGEX.test(email)) {
    throw new HttpError(400, "Enter a valid email address.", "INVALID_EMAIL");
  }
  enforce(limiterPasswordReset, `forgot:${email}`);
  const { error } = await supabase.auth.resetPasswordForEmail(email, {
    redirectTo: PASSWORD_RESET_REDIRECT_URL,
  });
  if (error) {
    if (error.status === 429) throw new HttpError(429, "Too many requests. Please try again later.", "RATE_LIMITED");
    console.error(`[${requestId}] forgot-password: ${error.status || ""} ${error.message}`);
  }
  sendJson(res, 200, {
    success: true,
    message: "If an account exists for this email, a password reset link has been sent.",
  });
});

route("POST", "/api/auth/reset-password", async ({ req, res, requestId }) => {
  const body = await getJsonBody(req);
  const password = String(body.password ?? body.newPassword ?? body.new_password ?? "");
  const accessToken = String(body.accessToken ?? body.access_token ?? "").trim();
  const tokenHash = String(body.tokenHash ?? body.token_hash ?? "").trim();
  if (!password) throw new HttpError(400, "A new password is required");
  if (password.length < 8) throw new HttpError(400, "Password must contain at least 8 characters");
  if (password.length > 128) throw new HttpError(400, "Password must contain at most 128 characters");
  if (!accessToken && !tokenHash) throw new HttpError(400, "Missing recovery token", "RECOVERY_TOKEN_MISSING");
  const invalidLink = () =>
    new HttpError(401, "This reset link is invalid or has expired. Request a new one.", "INVALID_RESET_TOKEN");
  let user = null;
  let sessionToken = null;
  if (tokenHash) {
    if (tokenHash.length > 512) throw invalidLink();
    const { data, error } = await supabase.auth.verifyOtp({ token_hash: tokenHash, type: "recovery" });
    if (error || !data?.user || !data?.session) throw invalidLink();
    user = data.user;
    sessionToken = data.session.access_token;
  } else {
    if (accessToken.length > 4096) throw invalidLink();
    if (!isRecoverySessionToken(accessToken)) throw invalidLink();
    const { data: { user: found }, error } = await supabase.auth.getUser(accessToken);
    if (error || !found) throw invalidLink();
    user = found;
    sessionToken = accessToken;
  }
  enforce(limiterAccount, `reset:${user.id}`);
  const { error: updateError } = await adminUpdateUser(user.id, { password });
  if (updateError) {
    if (updateError.code === "same_password" || updateError.code === "weak_password") {
      throw new HttpError(400, updateError.message || "This password cannot be used.", updateError.code);
    }
    throw dbError("auth.admin.updateUserById(password)", updateError);
  }
  try {
    await supabaseAdmin.auth.admin.signOut(sessionToken, "global");
  } catch (signOutError) {
    console.warn(`[${requestId}] reset-password: session revoke failed:`, signOutError?.message || signOutError);
  }
  authCacheInvalidateUser(user.id);
  sendJson(res, 200, { success: true, message: "Password updated successfully. You can now sign in." });
});

function registerOAuthLoginRoute(provider, extraOptions) {
  route("POST", `/api/auth/${provider}/url`, async ({ req, res }) => {
    const body = await getJsonBody(req).catch(() => ({}));
    const redirectTo = sanitizeRedirectTo(body.redirectTo);
    const { data, error } = await supabaseOAuth.auth.signInWithOAuth({
      provider,
      options: { redirectTo, skipBrowserRedirect: true, ...extraOptions },
    });
    if (error || !data?.url) throw error || new Error(`${provider}/url: no URL returned`);
    sendJson(res, 200, { success: true, url: data.url });
  });
}

registerOAuthLoginRoute("google", {
  queryParams: { access_type: "offline", prompt: "select_account" },
});
registerOAuthLoginRoute("github", { scopes: "read:user user:email" });

route("POST", "/api/auth/logout", async ({ req, res }) => {
  const authorization = req.headers.authorization || "";
  const token = authorization.replace(/^Bearer\s+/i, "").trim();
  if (token && token.length <= 4096) {
    const cachedUser = authCacheGet(token);
    try {
      await supabaseAdmin.auth.admin.signOut(token, "local");
    } catch (error) {
      console.warn("Logout revoke failed:", error?.message || error);
    }
    if (cachedUser) authCacheInvalidateUser(cachedUser.id);
  }
  sendJson(res, 200, { success: true }, {
    "Set-Cookie": clearRefreshCookieHeader(),
  });
});

route("POST", "/api/auth/sessions/revoke-others", async ({ res, user, token }) => {
  const { error } = await supabaseAdmin.auth.admin.signOut(token, "others");
  if (error) throw dbError("auth.admin.signOut(others)", error);
  authCacheInvalidateUser(user.id);
  sendJson(res, 200, { success: true });
}, { auth: true });

route("POST", "/api/auth/refresh", async ({ req, res }) => {
  const body = await getJsonBody(req);
  // Accepte les anciennes sessions via body et les nouvelles via cookie HttpOnly.
  const refreshToken = String(
    body.refreshToken || body.refresh_token ||
    readRequestCookie(req, REFRESH_COOKIE_NAME) || ""
  );

  if (!refreshToken || refreshToken.length > 4096) {
    sendJson(res, 401, {
      success: false,
      error: "No active session",
      code: "NO_REFRESH_TOKEN",
    }, { "Set-Cookie": clearRefreshCookieHeader() });
    return;
  }

  const { data, error } = await withLock(`auth-refresh:${sha256(refreshToken)}`, () =>
    supabase.auth.refreshSession({ refresh_token: refreshToken })
  );
  if (error || !data.session) {
    sendJson(res, 401, {
      success: false,
      error: "Invalid or expired refresh token",
      code: "INVALID_REFRESH_TOKEN",
    }, { "Set-Cookie": clearRefreshCookieHeader() });
    return;
  }
  if (data.user) authCacheSet(data.session.access_token, data.user);
  sendJson(res, 200, {
    success: true,
    session: sessionPayload(data.session),
    aal: getTokenAal(data.session.access_token),
  });
});

route("POST", "/api/auth/resend-verification", async ({ res, user }) => {
  if (user.email_confirmed_at) throw new HttpError(400, "This email is already verified");
  if (!user.email) throw new HttpError(400, "No email associated with this account");
  enforce(limiterAccount, `resend:${user.id}`);
  const { error } = await supabase.auth.resend({ type: "signup", email: user.email });
  if (error) throw error;
  sendJson(res, 200, { success: true, message: "Verification email sent" });
}, { auth: true });

// ============================================================
// ROUTES — MFA (proxy complet)
// ============================================================
route("GET", "/api/auth/mfa/status", async ({ res, user, token }) => {
  const factors = verifiedFactorsOf(user).filter(isTotp);
  const aal = getTokenAal(token) || "aal1";
  const hasMfa = factors.length > 0;
  const verifiedSession = await hasVerifiedMfaSession(user.id, getTokenSessionId(token));
  const requiresChallenge = hasMfa && aal !== "aal2" && !verifiedSession;
  sendJson(res, 200, {
    success: true,
    aal,
    next_aal: requiresChallenge ? "aal2" : aal,
    mfa_enabled: hasMfa,
    requires_challenge: requiresChallenge,
    factors: factors.map(toPublicFactor),
  });
}, { auth: true });

route("GET", "/api/mfa/factors", ({ res, url, user }) => {
  const includeUnverified = url.searchParams.get("status") === "all";
  const factors = (Array.isArray(user.factors) ? user.factors : [])
    .filter(
      (f) =>
        isTotp(f) &&
        (f.status === "verified" || (includeUnverified && f.status === "unverified"))
    )
    .map(toPublicFactor);
  sendJson(res, 200, { success: true, factors });
}, { auth: true });

route("GET", "/api/mfa/recovery-codes", async ({ res, user }) => {
  const batch = await getLatestRecoveryCodeBatch(user.id);
  const remaining = batch
    ? await getRemainingRecoveryCodeCount(user.id, batch.batch_id)
    : 0;
  sendJson(res, 200, {
    success: true,
    remaining,
    generatedAt: batch?.created_at || null,
  });
}, { auth: true });

route("POST", "/api/mfa/recovery-codes", async ({ res, user, token }) => {
  await requireAal2(user, token);
  if (!userHasVerifiedMfa(user)) {
    throw new HttpError(400, "Enable an authenticator before generating recovery codes");
  }
  const codes = Array.from({ length: 10 }, generateRecoveryCode);
  const hashes = codes.map((code) => recoveryCodeHash(code.replace("-", "")));
  const batchId = crypto.randomUUID();
  await replaceRecoveryCodeBatch(user.id, batchId, hashes);
  sendSecurityEmail(user.id, "recovery_codes_regenerated", { count: codes.length });
  sendJson(res, 200, { success: true, codes });
}, { auth: true });

route("POST", "/api/mfa/recovery-codes/verify", async ({ req, res, user, token }) => {
  const body = await getJsonBody(req);
  if (typeof body.code !== "string" || body.code.length > 32) {
    throw new HttpError(400, "Invalid or already used recovery code", "INVALID_RECOVERY_CODE");
  }
  const normalizedCode = body.code.toUpperCase().replace(/[\s-]/g, "");
  if (!/^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{10}$/.test(normalizedCode)) {
    throw new HttpError(400, "Invalid or already used recovery code", "INVALID_RECOVERY_CODE");
  }
  const attemptKey = authAttemptKey("user", user.id, "-");
  await checkAuthAttemptLimit(attemptKey);
  const sessionId = getTokenSessionId(token);
  if (!sessionId) throw new HttpError(401, "Invalid session", "INVALID_SESSION");
  const batch = await getLatestRecoveryCodeBatch(user.id);
  const invalidCode = async () => {
    await recordAuthAttemptFailure(attemptKey);
    throw new HttpError(400, "Invalid or already used recovery code", "INVALID_RECOVERY_CODE");
  };
  if (!batch) return invalidCode();
  const { data: recoveryCodes, error: listError } = await supabaseAdmin
    .from("mfa_recovery_codes")
    .select("code_hash")
    .eq("user_id", user.id)
    .eq("batch_id", batch.batch_id);
  if (listError) throw dbError("mfa_recovery_codes.lookup", listError);
  if (!Array.isArray(recoveryCodes)) {
    throw dbError("mfa_recovery_codes.lookup", new Error("Invalid row list"));
  }
  const candidateHash = recoveryCodeHash(normalizedCode);
  const candidateBuffer = Buffer.from(candidateHash, "hex");
  let matchedHash = null;
  for (const row of recoveryCodes.length
    ? recoveryCodes
    : [{ code_hash: "0".repeat(64) }]) {
    const storedBuffer = Buffer.from(row.code_hash, "hex");
    const matches =
      storedBuffer.length === candidateBuffer.length &&
      crypto.timingSafeEqual(storedBuffer, candidateBuffer);
    if (matches) matchedHash = row.code_hash;
  }
  if (!matchedHash) return invalidCode();
  const now = new Date();
  const expiresAt = new Date(
    now.getTime() + MFA_VERIFIED_SESSION_TTL_MINUTES * 60_000
  ).toISOString();
  const { data: consumed, error: consumeError } = await supabaseAdmin.rpc(
    "mfa_recovery_consume_code",
    {
      p_user_id: user.id,
      p_batch_id: batch.batch_id,
      p_code_hash: matchedHash,
      p_session_id: sessionId,
      p_verified_at: now.toISOString(),
      p_expires_at: expiresAt,
    }
  );
  if (consumeError) throw dbError("mfa_recovery_consume_code", consumeError);
  const result = Array.isArray(consumed) ? consumed[0] : null;
  if (!result) return invalidCode();
  const remaining = Number(result.remaining);
  if (!Number.isSafeInteger(remaining) || remaining < 0) {
    throw dbError("mfa_recovery_consume_code", new Error("Invalid remaining count"));
  }
  await resetAuthAttemptFailures(attemptKey);
  sendSecurityEmail(user.id, "recovery_code_used", { remaining });
  sendJson(res, 200, {
    success: true,
    session: { access_token: token },
    remaining,
  });
}, { auth: true });

route("POST", "/api/mfa/passkeys/register/options", async ({ req, res, user, token }) => {
  requireTotpForPasskey(user);
  await requireAal2(user, token);
  const body = await getJsonBody(req).catch(() => ({}));
  const attachment =
    body.attachment === "platform" || body.attachment === "cross-platform"
      ? body.attachment
      : undefined;
  const sessionId = getTokenSessionId(token);
  if (!sessionId) throw new HttpError(401, "Invalid session", "INVALID_SESSION");
  const credentials = await getWebAuthnCredentials(user.id);
  const displayName = [
    user.user_metadata?.first_name,
    user.user_metadata?.last_name,
  ]
    .filter((part) => typeof part === "string" && part.trim())
    .join(" ")
    .slice(0, 64);
  const options = await generateRegistrationOptions({
    rpName: WEBAUTHN_RP_NAME,
    rpID: WEBAUTHN_RP_ID,
    userName: (user.email || user.id).slice(0, 64),
    userID: Buffer.from(user.id, "utf8"),
    userDisplayName: (displayName || user.email || "Stone user").slice(0, 64),
    timeout: 5 * 60 * 1000,
    attestationType: "none",
    excludeCredentials: credentials.map((credential) => ({
      id: credential.credential_id,
      transports: normalizedWebAuthnTransports(credential.transports),
    })),
    authenticatorSelection: {
      residentKey: "required",
      userVerification: "required",
      ...(attachment ? { authenticatorAttachment: attachment } : {}),
    },
  });
  await createWebAuthnChallenge(user.id, sessionId, "register", options.challenge);
  sendJson(res, 200, { success: true, options });
}, { auth: true });

route("POST", "/api/mfa/passkeys/register/verify", async ({ req, res, user, token }) => {
  requireTotpForPasskey(user);
  await requireAal2(user, token);
  const body = await getJsonBody(req);
  validateWebAuthnResponse(body.response);
  if (
    body.name !== undefined &&
    (typeof body.name !== "string" ||
      body.name.trim().length === 0 ||
      body.name.trim().length > 100 ||
      /[\u0000-\u001f\u007f]/.test(body.name))
  ) {
    throw new HttpError(400, "Invalid passkey name", "INVALID_PASSKEY_NAME");
  }
  const sessionId = getTokenSessionId(token);
  if (!sessionId) throw new HttpError(401, "Invalid session", "INVALID_SESSION");
  const challenge = await consumeWebAuthnChallenge(user.id, sessionId, "register");
  let verification;
  try {
    verification = await verifyRegistrationResponse({
      response: body.response,
      expectedChallenge: challenge,
      expectedOrigin: WEBAUTHN_ORIGIN,
      expectedRPID: WEBAUTHN_RP_ID,
      requireUserVerification: true,
    });
  } catch (error) {
    console.error("[webauthn] registration verification failed:", error?.name || "Error");
    throw new HttpError(400, "Invalid WebAuthn response", "INVALID_WEBAUTHN_RESPONSE");
  }
  const credential = verification.registrationInfo?.credential;
  if (
    !verification.verified ||
    !credential ||
    typeof credential.id !== "string" ||
    credential.id !== body.response.id ||
    credential.id.length < 1 ||
    credential.id.length > 2048 ||
    !(credential.publicKey instanceof Uint8Array) ||
    credential.publicKey.length === 0 ||
    !Number.isSafeInteger(credential.counter) ||
    credential.counter < 0
  ) {
    throw new HttpError(400, "Invalid WebAuthn response", "INVALID_WEBAUTHN_RESPONSE");
  }
  const name = body.name?.trim() || "Passkey";
  const { data, error } = await supabaseAdmin
    .from("webauthn_credentials")
    .insert({
      user_id: user.id,
      credential_id: credential.id,
      public_key: Buffer.from(credential.publicKey).toString("base64url"),
      counter: credential.counter,
      transports: normalizedWebAuthnTransports(credential.transports),
      name,
    })
    .select("id,created_at")
    .single();
  if (error) throw dbError("webauthn_credentials.insert", error);
  sendSecurityEmail(user.id, "authenticator_added", { factorType: "passkey" });
  sendJson(res, 200, {
    success: true,
    passkey: { id: data.id, name, createdAt: data.created_at },
  });
}, { auth: true });

route("GET", "/api/mfa/passkeys", async ({ res, user }) => {
  const credentials = await getWebAuthnCredentials(user.id);
  sendJson(res, 200, {
    success: true,
    passkeys: credentials.map((credential) => ({
      id: credential.id,
      name: credential.name,
      createdAt: credential.created_at,
      lastUsedAt: credential.last_used_at,
    })),
  });
}, { auth: true });

route("DELETE", "/api/mfa/passkeys", async ({ res, url, user, token }) => {
  await requireAal2(user, token);
  const id = url.searchParams.get("id");
  if (
    !id ||
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id)
  ) {
    throw new HttpError(400, "Invalid passkey id", "INVALID_PASSKEY_ID");
  }
  const { data, error } = await supabaseAdmin
    .from("webauthn_credentials")
    .delete()
    .eq("id", id)
    .eq("user_id", user.id)
    .select("id")
    .maybeSingle();
  if (error) throw dbError("webauthn_credentials.delete", error);
  if (!data) throw new HttpError(404, "Passkey not found", "PASSKEY_NOT_FOUND");
  sendJson(res, 200, { success: true });
}, { auth: true });

route("POST", "/api/mfa/passkeys/authenticate/options", async ({ res, user, token }) => {
  requireTotpForPasskey(user);
  const sessionId = getTokenSessionId(token);
  if (!sessionId) throw new HttpError(401, "Invalid session", "INVALID_SESSION");
  const credentials = await getWebAuthnCredentials(user.id);
  if (credentials.length === 0) {
    throw new HttpError(400, "No passkeys are registered", "NO_PASSKEYS");
  }
  const options = await generateAuthenticationOptions({
    rpID: WEBAUTHN_RP_ID,
    allowCredentials: credentials.map((credential) => ({
      id: credential.credential_id,
      transports: normalizedWebAuthnTransports(credential.transports),
    })),
    timeout: 5 * 60 * 1000,
    userVerification: "required",
  });
  await createWebAuthnChallenge(user.id, sessionId, "authenticate", options.challenge);
  sendJson(res, 200, { success: true, options });
}, { auth: true });

route("POST", "/api/mfa/passkeys/authenticate/verify", async ({ req, res, user, token }) => {
  requireTotpForPasskey(user);
  const body = await getJsonBody(req);
  validateWebAuthnResponse(body.response);
  const sessionId = getTokenSessionId(token);
  if (!sessionId) throw new HttpError(401, "Invalid session", "INVALID_SESSION");
  const challenge = await consumeWebAuthnChallenge(user.id, sessionId, "authenticate");
  const { data: credential, error: lookupError } = await supabaseAdmin
    .from("webauthn_credentials")
    .select("id,credential_id,public_key,counter,transports")
    .eq("user_id", user.id)
    .eq("credential_id", body.response.id)
    .maybeSingle();
  if (lookupError) throw dbError("webauthn_credentials.lookup", lookupError);
  if (!credential) {
    throw new HttpError(400, "Invalid WebAuthn response", "INVALID_WEBAUTHN_RESPONSE");
  }
  const currentCounter = Number(credential.counter);
  if (
    !Number.isSafeInteger(currentCounter) ||
    currentCounter < 0 ||
    typeof credential.public_key !== "string" ||
    !/^[A-Za-z0-9_-]+$/.test(credential.public_key)
  ) {
    throw dbError("webauthn_credentials.lookup", new Error("Invalid credential data"));
  }
  let verification;
  try {
    verification = await verifyAuthenticationResponse({
      response: body.response,
      expectedChallenge: challenge,
      expectedOrigin: WEBAUTHN_ORIGIN,
      expectedRPID: WEBAUTHN_RP_ID,
      requireUserVerification: true,
      credential: {
        id: credential.credential_id,
        publicKey: Buffer.from(credential.public_key, "base64url"),
        counter: currentCounter,
        transports: normalizedWebAuthnTransports(credential.transports),
      },
    });
  } catch (error) {
    console.error("[webauthn] authentication verification failed:", error?.name || "Error");
    throw new HttpError(400, "Invalid WebAuthn response", "INVALID_WEBAUTHN_RESPONSE");
  }
  if (
    !verification.verified ||
    verification.authenticationInfo.credentialID !== credential.credential_id ||
    !Number.isSafeInteger(verification.authenticationInfo.newCounter) ||
    verification.authenticationInfo.newCounter < currentCounter
  ) {
    throw new HttpError(400, "Invalid WebAuthn response", "INVALID_WEBAUTHN_RESPONSE");
  }
  const now = new Date().toISOString();
  const { data: updatedCredential, error: updateError } = await supabaseAdmin
    .from("webauthn_credentials")
    .update({
      counter: verification.authenticationInfo.newCounter,
      last_used_at: now,
    })
    .eq("id", credential.id)
    .eq("counter", currentCounter)
    .select("id")
    .maybeSingle();
  if (updateError) throw dbError("webauthn_credentials.update_counter", updateError);
  if (!updatedCredential) {
    throw new HttpError(400, "Invalid WebAuthn response", "INVALID_WEBAUTHN_RESPONSE");
  }
  await recordVerifiedMfaSession(user.id, sessionId, "passkey");
  sendJson(res, 200, { success: true, session: { access_token: token } });
}, { auth: true });

route("POST", "/api/mfa/enroll", async ({ res, user, token }) => {
  if (userHasVerifiedMfa(user)) await requireAal2(user, token);
  enforce(limiterAccount, `mfa-enroll:${user.id}`);
  const stale = (Array.isArray(user.factors) ? user.factors : []).filter(
    (f) => isTotp(f) && f.status === "unverified"
  );
  for (const f of stale) {
    try {
      await supabaseAuthRequest(`/factors/${encodeURIComponent(f.id)}`, {
        method: "DELETE",
        token,
      });
    } catch (e) {
      console.warn("[mfa] purge stale factor failed:", e.message);
    }
  }
  const data = await supabaseAuthRequest("/factors", {
    method: "POST",
    token,
    json: {
      factor_type: "totp",
      friendly_name: `Authenticator ${Date.now()}`,
    },
  });
  authCacheInvalidateUser(user.id);
  const factorId = data?.id;
  const qrCode = data?.totp?.qr_code;
  const secret = data?.totp?.secret;
  if (!factorId) {
    throw new HttpError(502, "Supabase did not return a factor id", "MFA_ENROLL_NO_FACTOR");
  }
  if (!qrCode || !secret) {
    throw new HttpError(502, "Supabase did not return TOTP credentials", "MFA_ENROLL_INCOMPLETE");
  }
  sendJson(res, 200, {
    success: true,
    factorId,
    qrCode,
    secret,
  });
}, { auth: true });

route("POST", "/api/mfa/enroll/verify", async ({ req, res, user, token }) => {
  const body = await getJsonBody(req);
  const factorId = typeof body.factorId === "string" ? body.factorId.trim() : "";
  const code = typeof body.code === "string" ? body.code : "";
  if (!factorId || factorId.length > 128) throw new HttpError(400, "Missing factorId");
  if (!/^\d{6,8}$/.test(code)) throw new HttpError(400, "Invalid code", "INVALID_CODE");
  const attemptKey = authAttemptKey("user", user.id, "-");
  await checkAuthAttemptLimit(attemptKey);
  const alreadyHadAuthenticator = userHasVerifiedMfa(user);
  const session = await verifyMfaCodeWithAttempts(factorId, code, token, attemptKey);
  authCacheInvalidateUser(user.id);
  sendSecurityEmail(
    user.id,
    alreadyHadAuthenticator ? "authenticator_added" : "mfa_activated",
    { factorType: "totp" }
  );
  sendJson(res, 200, {
    success: true,
    session: {
      access_token: session.access_token,
      refresh_token: session.refresh_token,
    },
  });
}, { auth: true });

route("POST", "/api/mfa/verify", async ({ req, res, user, token }) => {
  const body = await getJsonBody(req);
  let factorId = typeof body.factorId === "string" ? body.factorId.trim() : "";
  const code = typeof body.code === "string" ? body.code : "";
  if (!/^\d{6,8}$/.test(code)) throw new HttpError(400, "Invalid code", "INVALID_CODE");
  if (factorId.length > 128) throw new HttpError(400, "Invalid factorId", "INVALID_FACTOR_ID");
  if (!factorId) {
    const first = (Array.isArray(user.factors) ? user.factors : []).find(
      (f) => isTotp(f) && f.status === "verified"
    );
    if (!first) throw new HttpError(400, "No authenticator found", "NO_MFA_FACTOR");
    factorId = first.id;
  }
  const attemptKey = authAttemptKey("user", user.id, "-");
  await checkAuthAttemptLimit(attemptKey);
  const session = await verifyMfaCodeWithAttempts(factorId, code, token, attemptKey);
  sendJson(res, 200, {
    success: true,
    session: {
      access_token: session.access_token,
      refresh_token: session.refresh_token,
    },
  });
}, { auth: true });

route("DELETE", "/api/mfa/factors", async ({ res, url, user, token }) => {
  const factorId = url.searchParams.get("factorId");
  if (!factorId || factorId.length > 128) throw new HttpError(400, "Missing factorId");
  const factor = (Array.isArray(user.factors) ? user.factors : []).find(
    (f) => f.id === factorId
  );
  if (!factor) throw new HttpError(404, "Factor not found", "FACTOR_NOT_FOUND");
  const verifiedTotpCount = verifiedFactorsOf(user).filter(isTotp).length;
  if (factor.status === "verified") {
    await requireAal2(user, token);
  }
  await supabaseAuthRequest(`/factors/${encodeURIComponent(factorId)}`, {
    method: "DELETE",
    token,
  });
  authCacheInvalidateUser(user.id);
  if (factor.status === "verified" && verifiedTotpCount === 1) {
    sendSecurityEmail(user.id, "mfa_disabled", { factorType: "totp" });
  }
  sendJson(res, 200, { success: true });
}, { auth: true });

// ============================================================
// ROUTES — TAGS
// ============================================================
function parseTagInput(body) {
  const name = String(body.name ?? "").trim();
  if (!name) {
    throw new HttpError(400, "Tag name is required", "TAG_NAME_REQUIRED");
  }
  if (name.length > TAG_NAME_MAX) {
    throw new HttpError(
      400,
      `Tag name must be at most ${TAG_NAME_MAX} characters`,
      "TAG_NAME_TOO_LONG"
    );
  }
  if (/[\u0000-\u001f\u007f]/.test(name)) {
    throw new HttpError(400, "Invalid tag name", "TAG_NAME_INVALID");
  }
  let color = null;
  if (body.color !== undefined && body.color !== null && body.color !== "") {
    const raw = String(body.color).trim();
    if (!TAG_COLOR_PATTERN.test(raw)) {
      throw new HttpError(400, "Invalid tag color (expected #RRGGBB)", "TAG_COLOR_INVALID");
    }
    color = raw.toLowerCase();
  }
  return { name, color };
}

function formatTag(row) {
  return {
    id: row.id,
    name: row.name,
    color: row.color || null,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

route("GET", "/api/tags", async ({ res, user }) => {
  const { data, error } = await supabaseAdmin
    .from("tags")
    .select("id,name,color,created_at,updated_at")
    .eq("workspace_id", user.workspace_id)
    .order("name", { ascending: true });
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      console.warn("[tags] table manquante — retourne []");
      sendJson(res, 200, { success: true, tags: [] });
      return;
    }
    throw dbError("tags.list", error);
  }
  sendJson(res, 200, { success: true, tags: (data || []).map(formatTag) });
}, { auth: true });

route(["POST", "PUT"], "/api/tags", async ({ req, res, user }) => {
  await requireWorkspaceRole(user.workspace_id, user.id, ["Owner", "Admin", "Editor"]);
  enforce(limiterTags, `tags:${user.id}`);
  const body = await getJsonBody(req);
  const { name, color } = parseTagInput(body);
  const idInput = body.id ?? body.tag_id;
  const hasId = idInput !== undefined && idInput !== null && idInput !== "";
  let id = null;
  if (hasId) {
    id = String(idInput);
    if (!TAG_ID_PATTERN.test(id)) {
      throw new HttpError(400, "Invalid tag id", "TAG_ID_INVALID");
    }
  }
  if (!hasId) {
    const { count, error: countError } = await supabaseAdmin
      .from("tags")
      .select("id", { count: "exact", head: true })
      .eq("workspace_id", user.workspace_id);
    if (countError) {
      if (isSchemaCacheMissingError(countError)) {
        throw new HttpError(503, "Tags are not available yet", "TAGS_UNAVAILABLE");
      }
      throw dbError("tags.count", countError);
    }
    if (Number(count) >= MAX_TAGS_PER_USER) {
      throw new HttpError(
        400,
        `You can have at most ${MAX_TAGS_PER_USER} tags.`,
        "TAGS_LIMIT_REACHED"
      );
    }
  }
  const row = {
    user_id: user.id,
    workspace_id: user.workspace_id,
    name,
    color,
    updated_at: new Date().toISOString(),
  };
  const query = hasId
    ? supabaseAdmin
        .from("tags")
        .update(row)
        .eq("id", id)
        .eq("workspace_id", user.workspace_id)
        .select("id,name,color,created_at,updated_at")
        .maybeSingle()
    : supabaseAdmin
        .from("tags")
        .insert(row)
        .select("id,name,color,created_at,updated_at")
        .maybeSingle();
  const { data, error } = await query;
  if (error) {
    if (error.code === "23505" || /duplicate key/i.test(error.message || "")) {
      throw new HttpError(409, "A tag with this name already exists", "TAG_DUPLICATE");
    }
    if (isSchemaCacheMissingError(error)) {
      throw new HttpError(503, "Tags are not available yet", "TAGS_UNAVAILABLE");
    }
    throw dbError("tags.save", error);
  }
  if (!data) {
    if (hasId) throw new HttpError(404, "Tag not found", "TAG_NOT_FOUND");
    throw dbError("tags.save", new Error("No row returned"));
  }
  sendJson(res, 200, { success: true, tag: formatTag(data) });
}, { auth: true });

route("DELETE", "/api/tags", async ({ req, res, url, user }) => {
  await requireWorkspaceRole(user.workspace_id, user.id, ["Owner", "Admin", "Editor"]);
  enforce(limiterTags, `tags:${user.id}`);
  let id = url.searchParams.get("id");
  if (!id) {
    const body = await getJsonBody(req).catch(() => ({}));
    id = body.id ?? body.tag_id ?? null;
  }
  if (!id || !TAG_ID_PATTERN.test(String(id))) {
    throw new HttpError(400, "Invalid tag id", "TAG_ID_INVALID");
  }
  const { data, error } = await supabaseAdmin
    .from("tags")
    .delete()
    .eq("id", id)
    .eq("workspace_id", user.workspace_id)
    .select("id")
    .maybeSingle();
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      sendJson(res, 200, { success: true });
      return;
    }
    throw dbError("tags.delete", error);
  }
  if (!data) throw new HttpError(404, "Tag not found", "TAG_NOT_FOUND");
  sendJson(res, 200, { success: true });
}, { auth: true });

// ============================================================
// ROUTES — GROUPS (colonnes du board : To Do, In Progress, …)
// ============================================================
const GROUP_COLUMNS = "id,name,color,created_at,updated_at";

function parseGroupInput(body) {
  const name = String(body.name ?? "").trim();
  if (!name) {
    throw new HttpError(400, "Group name is required", "GROUP_NAME_REQUIRED");
  }
  if (name.length > GROUP_NAME_MAX) {
    throw new HttpError(
      400,
      `Group name must be at most ${GROUP_NAME_MAX} characters`,
      "GROUP_NAME_TOO_LONG"
    );
  }
  if (/[\u0000-\u001f\u007f]/.test(name)) {
    throw new HttpError(400, "Invalid group name", "GROUP_NAME_INVALID");
  }
  if (GROUP_RESERVED_NAMES.has(name.toLowerCase())) {
    throw new HttpError(400, "This group name is reserved", "GROUP_NAME_RESERVED");
  }
  let color = null;
  if (body.color !== undefined && body.color !== null && body.color !== "") {
    const raw = String(body.color).trim();
    if (!TAG_COLOR_PATTERN.test(raw)) {
      throw new HttpError(400, "Invalid group color (expected #RRGGBB)", "GROUP_COLOR_INVALID");
    }
    color = raw.toLowerCase();
  }
  return { name, color };
}

function formatGroup(row) {
  return {
    id: row.id,
    name: row.name,
    color: row.color || null,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

route("GET", "/api/groups", async ({ res, user }) => {
  const { data, error } = await supabaseAdmin
    .from("groups")
    .select(GROUP_COLUMNS)
    .eq("workspace_id", user.workspace_id)
    .order("created_at", { ascending: true });
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      console.warn("[groups] table manquante — retourne []");
      sendJson(res, 200, { success: true, groups: [] });
      return;
    }
    throw dbError("groups.list", error);
  }
  sendJson(res, 200, { success: true, groups: (data || []).map(formatGroup) });
}, { auth: true });

route(["POST", "PUT"], "/api/groups", async ({ req, res, user }) => {
  await requireWorkspaceRole(user.workspace_id, user.id, ["Owner", "Admin", "Editor"]);
  enforce(limiterGroups, `groups:${user.id}`);
  const body = await getJsonBody(req);
  const { name, color } = parseGroupInput(body);

  const idInput = body.id ?? body.group_id;
  const hasId = idInput !== undefined && idInput !== null && idInput !== "";
  let id = null;
  if (hasId) {
    id = String(idInput);
    if (!TAG_ID_PATTERN.test(id)) {
      throw new HttpError(400, "Invalid group id", "GROUP_ID_INVALID");
    }
  } else {
    const { count, error: countError } = await supabaseAdmin
      .from("groups")
      .select("id", { count: "exact", head: true })
      .eq("workspace_id", user.workspace_id);
    if (countError) {
      if (isSchemaCacheMissingError(countError)) {
        throw new HttpError(503, "Groups are not available yet", "GROUPS_UNAVAILABLE");
      }
      throw dbError("groups.count", countError);
    }
    if (Number(count) >= MAX_GROUPS_PER_USER) {
      throw new HttpError(
        400,
        `You can have at most ${MAX_GROUPS_PER_USER} groups.`,
        "GROUPS_LIMIT_REACHED"
      );
    }
  }

  const row = {
    user_id: user.id,
    workspace_id: user.workspace_id,
    name,
    color,
    updated_at: new Date().toISOString(),
  };

  const query = hasId
    ? supabaseAdmin
        .from("groups")
        .update(row)
        .eq("id", id)
        .eq("workspace_id", user.workspace_id)
        .select(GROUP_COLUMNS)
        .maybeSingle()
    : supabaseAdmin
        .from("groups")
        .insert(row)
        .select(GROUP_COLUMNS)
        .maybeSingle();

  const { data, error } = await query;
  if (error) {
    if (error.code === "23505" || /duplicate key/i.test(error.message || "")) {
      throw new HttpError(409, "A group with this name already exists", "GROUP_DUPLICATE");
    }
    if (isSchemaCacheMissingError(error)) {
      throw new HttpError(503, "Groups are not available yet", "GROUPS_UNAVAILABLE");
    }
    throw dbError("groups.save", error);
  }
  if (!data) {
    if (hasId) throw new HttpError(404, "Group not found", "GROUP_NOT_FOUND");
    throw dbError("groups.save", new Error("No row returned"));
  }
  sendJson(res, 200, { success: true, group: formatGroup(data) });
}, { auth: true });

route("DELETE", "/api/groups", async ({ req, res, url, user }) => {
  await requireWorkspaceRole(user.workspace_id, user.id, ["Owner", "Admin", "Editor"]);
  enforce(limiterGroups, `groups:${user.id}`);
  let id = url.searchParams.get("id");
  if (!id) {
    const body = await getJsonBody(req).catch(() => ({}));
    id = body.id ?? body.group_id ?? null;
  }
  if (!id || !TAG_ID_PATTERN.test(String(id))) {
    throw new HttpError(400, "Invalid group id", "GROUP_ID_INVALID");
  }
  const { data, error } = await supabaseAdmin
    .from("groups")
    .delete()
    .eq("id", id)
    .eq("workspace_id", user.workspace_id)
    .select("id")
    .maybeSingle();
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      sendJson(res, 200, { success: true });
      return;
    }
    throw dbError("groups.delete", error);
  }
  if (!data) throw new HttpError(404, "Group not found", "GROUP_NOT_FOUND");
  sendJson(res, 200, { success: true });
}, { auth: true });

// ============================================================
// BLOC 3 — ROUTES — SAVED REPLIES
// ============================================================
const SAVED_REPLY_COLUMNS = "id,name,content,created_at,updated_at";

function parseSavedReplyInput(body) {
  const name = String(body.name ?? body.title ?? body.label ?? "").trim();
  const content = String(body.content ?? body.text ?? body.body ?? "").trim();
  if (!name) {
    throw new HttpError(400, "Saved reply name is required", "SAVED_REPLY_NAME_REQUIRED");
  }
  if (name.length > SAVED_REPLY_NAME_MAX) {
    throw new HttpError(
      400,
      `Saved reply name must be at most ${SAVED_REPLY_NAME_MAX} characters`,
      "SAVED_REPLY_NAME_TOO_LONG"
    );
  }
  if (/[\u0000-\u001f\u007f]/.test(name)) {
    throw new HttpError(400, "Invalid saved reply name", "SAVED_REPLY_NAME_INVALID");
  }
  if (!content) {
    throw new HttpError(400, "Saved reply content is required", "SAVED_REPLY_CONTENT_REQUIRED");
  }
  if (content.length > SAVED_REPLY_CONTENT_MAX) {
    throw new HttpError(
      400,
      `Saved reply content must be at most ${SAVED_REPLY_CONTENT_MAX} characters`,
      "SAVED_REPLY_CONTENT_TOO_LONG"
    );
  }
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(content)) {
    throw new HttpError(400, "Invalid saved reply content", "SAVED_REPLY_CONTENT_INVALID");
  }
  return { name, content };
}

function formatSavedReply(row) {
  return {
    id: row.id,
    name: row.name,
    content: row.content,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

route("GET", "/api/saved-replies", async ({ res, user }) => {
  const { data, error } = await supabaseAdmin
    .from("saved_replies")
    .select(SAVED_REPLY_COLUMNS)
    .eq("workspace_id", user.workspace_id)
    .order("created_at", { ascending: true });
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      console.warn("[saved_replies] table manquante — retourne []");
      sendJson(res, 200, { success: true, replies: [] });
      return;
    }
    throw dbError("saved_replies.list", error);
  }
  sendJson(res, 200, { success: true, replies: (data || []).map(formatSavedReply) });
}, { auth: true });

route(["POST", "PUT"], "/api/saved-replies", async ({ req, res, user }) => {
  await requireWorkspaceRole(user.workspace_id, user.id, ["Owner", "Admin", "Editor"]);
  enforce(limiterSavedReplies, `saved-replies:${user.id}`);
  const body = await getJsonBody(req);
  const { name, content } = parseSavedReplyInput(body);
  const idInput = body.id ?? body.reply_id;
  const hasId = idInput !== undefined && idInput !== null && idInput !== "";
  let id = null;
  if (hasId) {
    id = String(idInput);
    if (!SAVED_REPLY_ID_PATTERN.test(id)) {
      throw new HttpError(400, "Invalid saved reply id", "SAVED_REPLY_ID_INVALID");
    }
  } else {
    const { count, error: countError } = await supabaseAdmin
      .from("saved_replies")
      .select("id", { count: "exact", head: true })
      .eq("workspace_id", user.workspace_id);
    if (countError) {
      if (isSchemaCacheMissingError(countError)) {
        throw new HttpError(503, "Saved replies are not available yet", "SAVED_REPLIES_UNAVAILABLE");
      }
      throw dbError("saved_replies.count", countError);
    }
    if (Number(count) >= MAX_SAVED_REPLIES_PER_USER) {
      throw new HttpError(
        400,
        `You can have at most ${MAX_SAVED_REPLIES_PER_USER} saved replies.`,
        "SAVED_REPLIES_LIMIT_REACHED"
      );
    }
  }
  const row = {
    user_id: user.id,
    workspace_id: user.workspace_id,
    name,
    content,
    updated_at: new Date().toISOString(),
  };
  const query = hasId
    ? supabaseAdmin
        .from("saved_replies")
        .update(row)
        .eq("id", id)
        .eq("workspace_id", user.workspace_id)
        .select(SAVED_REPLY_COLUMNS)
        .maybeSingle()
    : supabaseAdmin
        .from("saved_replies")
        .insert(row)
        .select(SAVED_REPLY_COLUMNS)
        .maybeSingle();
  const { data, error } = await query;
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      throw new HttpError(503, "Saved replies are not available yet", "SAVED_REPLIES_UNAVAILABLE");
    }
    throw dbError("saved_replies.save", error);
  }
  if (!data) {
    if (hasId) throw new HttpError(404, "Saved reply not found", "SAVED_REPLY_NOT_FOUND");
    throw dbError("saved_replies.save", new Error("No row returned"));
  }
  sendJson(res, 200, { success: true, reply: formatSavedReply(data) });
}, { auth: true });

route("DELETE", "/api/saved-replies", async ({ req, res, url, user }) => {
  await requireWorkspaceRole(user.workspace_id, user.id, ["Owner", "Admin", "Editor"]);
  enforce(limiterSavedReplies, `saved-replies:${user.id}`);
  let id = url.searchParams.get("id");
  if (!id) {
    const body = await getJsonBody(req).catch(() => ({}));
    id = body.id ?? body.reply_id ?? null;
  }
  if (!id || !SAVED_REPLY_ID_PATTERN.test(String(id))) {
    throw new HttpError(400, "Invalid saved reply id", "SAVED_REPLY_ID_INVALID");
  }
  const { data, error } = await supabaseAdmin
    .from("saved_replies")
    .delete()
    .eq("id", id)
    .eq("workspace_id", user.workspace_id)
    .select("id")
    .maybeSingle();
  if (error) {
    if (isSchemaCacheMissingError(error)) {
      sendJson(res, 200, { success: true });
      return;
    }
    throw dbError("saved_replies.delete", error);
  }
  if (!data) throw new HttpError(404, "Saved reply not found", "SAVED_REPLY_NOT_FOUND");
  sendJson(res, 200, { success: true });
}, { auth: true });

// ============================================================
// ROUTES — WORKSPACE IDEAS (CREATE)
// ============================================================
function parseWorkspaceIdea(body) {
  const title = String(body.title || "").trim();
  const description = String(body.description || "").slice(0, 10000);
  const imageUrl = body.imageUrl == null ? null : String(body.imageUrl);
  const groupId = String(body.groupId || "unassigned").slice(0, 80);
  const tagIds = Array.isArray(body.tagIds)
    ? [...new Set(body.tagIds.map((value) => String(value)).filter((value) => value.length <= 80))].slice(0, 100)
    : [];
  if (!title || title.length > 500) throw new HttpError(400, "Idea title must contain between 1 and 500 characters.", "IDEA_TITLE_INVALID");
  if (imageUrl && imageUrl.length > 750000) throw new HttpError(413, "Idea image is too large. Choose a smaller image.", "IDEA_IMAGE_TOO_LARGE");
  return { title, description, image_url: imageUrl, group_id: groupId, tag_ids: tagIds };
}

async function validateWorkspaceIdeaRelations(idea, workspaceId) {
  if (idea.group_id !== "unassigned") {
    const { data: group, error } = await supabaseAdmin
      .from("groups")
      .select("id")
      .eq("id", idea.group_id)
      .eq("workspace_id", workspaceId)
      .maybeSingle();
    if (error) throw dbError("workspace_ideas.group validation", error);
    if (!group) throw new HttpError(400, "The selected group does not belong to this workspace.", "IDEA_GROUP_INVALID");
  }
  if (idea.tag_ids.length) {
    if (idea.tag_ids.some((id) => !TAG_ID_PATTERN.test(id))) {
      throw new HttpError(400, "One or more idea tags are invalid.", "IDEA_TAG_INVALID");
    }
    const { data: tags, error } = await supabaseAdmin
      .from("tags")
      .select("id")
      .eq("workspace_id", workspaceId)
      .in("id", idea.tag_ids);
    if (error) throw dbError("workspace_ideas.tag validation", error);
    if ((tags || []).length !== idea.tag_ids.length) {
      throw new HttpError(400, "One or more selected tags do not belong to this workspace.", "IDEA_TAG_INVALID");
    }
  }
}

function formatWorkspaceIdea(row) {
  return {
    id: row.id,
    title: row.title,
    description: row.description || "",
    imageUrl: row.image_url || undefined,
    groupId: row.group_id || "unassigned",
    tagIds: Array.isArray(row.tag_ids) ? row.tag_ids : [],
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

route("GET", "/api/ideas", async ({ res, user }) => {
  const { data, error } = await supabaseAdmin
    .from("workspace_ideas")
    .select("*")
    .eq("workspace_id", user.workspace_id)
    .order("created_at", { ascending: false });
  if (error) throw dbError("workspace_ideas.list", error);
  sendJson(res, 200, { success: true, ideas: (data || []).map(formatWorkspaceIdea) }, { "Cache-Control": "no-store, private" });
}, { auth: true });

route("POST", "/api/ideas", async ({ req, res, user }) => {
  await requireWorkspaceRole(user.workspace_id, user.id, ["Owner", "Admin", "Editor"]);
  const body = await getJsonBody(req);
  const idea = parseWorkspaceIdea(body);
  await validateWorkspaceIdeaRelations(idea, user.workspace_id);
  const row = { ...idea, workspace_id: user.workspace_id, created_by: user.id };
  const requestedId = String(body.id || "");
  if (requestedId) {
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(requestedId)) {
      throw new HttpError(400, "Invalid idea id.", "IDEA_ID_INVALID");
    }
    row.id = requestedId;
  }
  const { data, error } = await supabaseAdmin
    .from("workspace_ideas")
    .insert(row)
    .select("*")
    .single();
  if (error) throw dbError("workspace_ideas.create", error);
  sendJson(res, 201, { success: true, idea: formatWorkspaceIdea(data) });
}, { auth: true });

route("PUT", "/api/ideas", async ({ req, res, user }) => {
  await requireWorkspaceRole(user.workspace_id, user.id, ["Owner", "Admin", "Editor"]);
  const body = await getJsonBody(req);
  const id = String(body.id || "");
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id)) {
    throw new HttpError(400, "Invalid idea id.", "IDEA_ID_INVALID");
  }
  const idea = parseWorkspaceIdea(body);
  await validateWorkspaceIdeaRelations(idea, user.workspace_id);
  const { data, error } = await supabaseAdmin
    .from("workspace_ideas")
    .update({ ...idea, updated_at: new Date().toISOString() })
    .eq("id", id)
    .eq("workspace_id", user.workspace_id)
    .select("*")
    .maybeSingle();
  if (error) throw dbError("workspace_ideas.update", error);
  if (!data) throw new HttpError(404, "Idea not found in this workspace.", "IDEA_NOT_FOUND");
  sendJson(res, 200, { success: true, idea: formatWorkspaceIdea(data) });
}, { auth: true });

route("DELETE", "/api/ideas", async ({ url, res, user }) => {
  await requireWorkspaceRole(user.workspace_id, user.id, ["Owner", "Admin", "Editor"]);
  const id = String(url.searchParams.get("id") || "");
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(id)) {
    throw new HttpError(400, "Invalid idea id.", "IDEA_ID_INVALID");
  }
  const { data, error } = await supabaseAdmin
    .from("workspace_ideas")
    .delete()
    .eq("id", id)
    .eq("workspace_id", user.workspace_id)
    .select("id")
    .maybeSingle();
  if (error) throw dbError("workspace_ideas.delete", error);
  if (!data) throw new HttpError(404, "Idea not found in this workspace.", "IDEA_NOT_FOUND");
  sendJson(res, 200, { success: true });
}, { auth: true });

// ============================================================
// ROUTES — SCHEDULED POSTS
// ============================================================
function sanitizePostExtension(fileName) {
  const raw = String(fileName || "").split(".").pop() || "";
  const ext = raw.toLowerCase();
  return /^[a-z0-9]{1,10}$/.test(ext) ? ext : "bin";
}

const POST_MEDIA_EXTENSIONS = new Set([
  "jpg", "jpeg", "png", "gif", "webp", "avif", "heic", "heif", "bmp", "tif", "tiff",
  "mp4", "m4v", "mov", "webm", "mkv", "avi", "3gp",
]);

// Le bucket de médias est public : on n'y accepte que de vraies images / vidéos,
// jamais de HTML, de SVG ou de script qui s'exécuterait depuis notre domaine de stockage.
function validatePostMedia(file) {
  const mimeType = String(file.mimeType || "").toLowerCase();
  if (!/^(image|video)\/[a-z0-9][a-z0-9.+-]*$/.test(mimeType) || mimeType === "image/svg+xml") {
    throw new HttpError(400, "Unsupported media type. Use images or videos.", "UNSUPPORTED_MEDIA_TYPE");
  }
  const head = file.buffer.subarray(0, 512).toString("latin1").trimStart().toLowerCase();
  if (head.startsWith("<") || head.startsWith("<?xml") || head.startsWith("<svg")) {
    throw new HttpError(400, "Unsupported media type. Use images or videos.", "UNSUPPORTED_MEDIA_TYPE");
  }
  const rawExt = sanitizePostExtension(file.fileName);
  const ext = POST_MEDIA_EXTENSIONS.has(rawExt)
    ? rawExt
    : mimeType.startsWith("video/") ? "mp4" : "jpg";
  return { mimeType, ext };
}

async function uploadPostFile(userId, file) {
  const { mimeType, ext } = validatePostMedia(file);
  const objectPath = `${userId}/${crypto.randomUUID()}.${ext}`;
  const { error } = await supabaseAdmin.storage
    .from(POST_MEDIA_BUCKET)
    .upload(objectPath, file.buffer, { contentType: mimeType });
  if (error) throw error;
  const { data: pub } = supabaseAdmin.storage.from(POST_MEDIA_BUCKET).getPublicUrl(objectPath);
  return {
    url: pub.publicUrl,
    path: objectPath,
    kind: mimeType.startsWith("video/") ? "video" : "image",
  };
}

route("POST", "/api/posts", async (ctx) => {
  const { req, user } = ctx;
  enforce(limiterPosts, `posts:${user.id}`);
  const declared = Number(req.headers["content-length"] || 0);
  if (declared > MAX_POST_UPLOAD_TOTAL + 2 * 1024 * 1024) {
    throw tooLargeError("Post media is too large.");
  }
  // Les uploads lourds (ou de taille inconnue) partagent les créneaux vidéo :
  // sans cela, quelques requêtes simultanées suffisent à saturer la mémoire.
  const heavy = !declared || declared > 1024 * 1024;
  if (!heavy) return createPost(ctx, declared);
  await acquireVideoSlot();
  try {
    await createPost(ctx, declared);
  } finally {
    releaseVideoSlot();
  }
}, { auth: true });

async function createPost({ req, res, user }) {
  let upload;
  try {
    upload = await parseMultipartAny(req, {
      maxFiles: MAX_POST_FILES,
      maxFileSize: MAX_POST_FILE_SIZE,
      maxTotalBytes: MAX_POST_UPLOAD_TOTAL + 2 * 1024 * 1024,
    });
  } catch (error) {
    if (error?.code === "FILE_TOO_LARGE") {
      throw new HttpError(
        400,
        `Each file must be under ${MAX_POST_FILE_SIZE / 1024 / 1024} MB.`,
        "FILE_TOO_LARGE"
      );
    }
    if (error?.code === "TOO_MANY_FILES") {
      throw new HttpError(
        400,
        `Posts are limited to ${MAX_POST_FILES} files.`,
        "TOO_MANY_FILES"
      );
    }
    throw error instanceof HttpError ? error : new HttpError(400, "Could not read the uploaded files.");
  }
  let data;
  try {
    data = JSON.parse(upload.fields.data || "{}");
  } catch {
    throw new HttpError(400, "Invalid data JSON", "INVALID_DATA_JSON");
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw new HttpError(400, "Invalid data payload", "INVALID_DATA_PAYLOAD");
  }
  const userId = user.id;
  const files = upload.files;
  for (const f of files) {
    if (f.fieldname === "media" || f.fieldname.startsWith("media_")) validatePostMedia(f);
  }
  const workspaceId = await resolveWorkspaceIdForUser(user.id, req.headers["x-stone-workspace-id"]);
  user.workspace_id = workspaceId;
  const requestContext = workspaceRequestContext.getStore();
  if (requestContext) {
    requestContext.userId = user.id;
    requestContext.workspaceId = workspaceId;
  }
  const actorMembership = await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin", "Editor"]);
  const { data: workspaceSettings, error: workspaceSettingsError } = await supabaseAdmin
    .from("workspaces")
    .select("require_post_approval")
    .eq("id", workspaceId)
    .single();
  if (workspaceSettingsError) throw dbError("workspaces.post approval setting", workspaceSettingsError);
  const approvalStatus = workspaceSettings?.require_post_approval
    && actorMembership.role === "Editor"
    && data.scheduleMode !== "save_in_folder"
      ? "pending"
      : "not_required";
  const external = Array.isArray(data.externalNetworks) ? data.externalNetworks : [];
  const networks = [...new Set([
    ...(Array.isArray(data.networks) ? data.networks : []),
    ...external,
  ])];
  if (networks.length === 0) {
    throw new HttpError(400, "At least one network is required", "NO_NETWORK");
  }
  if (data.scheduleMode !== "save_in_folder") {
    for (const provider of SOCIAL_MANAGED_PROVIDERS) {
      if (!networks.includes(provider)) continue;
      const account = await getSocialAccount(provider, userId, { refresh: false, workspaceId: user.workspace_id });
      if (!account?.access_token) {
        throw new HttpError(409, SOCIAL_PROVIDER_LABELS[provider] + " is not connected. Connect it from Settings > Channels first.", "SOCIAL_ACCOUNT_NOT_CONNECTED");
      }
      const expiresAt = account.access_expires_at ? new Date(account.access_expires_at).getTime() : Infinity;
      if (expiresAt <= Date.now() + 30000) {
        throw new HttpError(409, SOCIAL_PROVIDER_LABELS[provider] + " needs to be reconnected before publishing.", "SOCIAL_TOKEN_EXPIRED");
      }
      const ownMedia = files.filter((f) => f.fieldname === "media_" + provider);
      const providerMedia = ownMedia.length ? ownMedia : files.filter((f) => f.fieldname === "media");
      if (providerMedia.length) {
        throw new HttpError(400, SOCIAL_PROVIDER_LABELS[provider] + " currently supports text-only publishing in Stone. Remove its attached media or select a media-supported channel.", "SOCIAL_TEXT_ONLY");
      }
    }
  }

  if (networks.includes("threads") && data.scheduleMode !== "save_in_folder") {
    // On refuse dès maintenant ce que Threads refuserait au moment de publier,
    // avant d'enregistrer le post ou d'envoyer les fichiers.
    const own = files.filter((f) => f.fieldname === "media_threads");
    const threadsFiles = own.length ? own : files.filter((f) => f.fieldname === "media");
    const threadsText = String((data.contents && typeof data.contents === "object" ? data.contents.threads : undefined) ?? data.content ?? "");
    validateThreadsPostInput(threadsText, threadsFiles.map((f) => ({
      mimeType: String(f.mimeType || "").toLowerCase(), size: f.buffer?.length || 0,
    })));
    const threadsAccount = await getThreadsAccount(userId, { refresh: false }).catch(() => null);
    if (!threadsAccount?.account_id) {
      throw new HttpError(409, "Threads is not connected. Connect it from the Channels page, then try again.", "THREADS_NOT_CONNECTED");
    }
  }
  const shared = await Promise.all(
    files.filter((f) => f.fieldname === "media").map((f) => uploadPostFile(userId, f))
  );
  const contents = data.contents && typeof data.contents === "object" ? data.contents : {};
  const channelKeys = data.channelKeys && typeof data.channelKeys === "object" ? data.channelKeys : {};
  let scheduledAt = null;
  if (data.scheduleMode === "later") {
    const parsed = new Date(data.scheduledAt);
    if (Number.isNaN(parsed.getTime())) {
      throw new HttpError(400, "Invalid scheduledAt", "INVALID_SCHEDULED_AT");
    }
    scheduledAt = parsed.toISOString();
  } else if (data.scheduleMode === "now") {
    scheduledAt = new Date().toISOString();
  }
  const rows = [];
  for (const network of networks) {
    const own = files.filter((f) => f.fieldname === `media_${network}`);
    const media = own.length
      ? await Promise.all(own.map((f) => uploadPostFile(userId, f)))
      : shared;
    rows.push({
      user_id: userId,
      created_by: userId,
      assigned_to: null,
      approval_status: approvalStatus,
      approval_requested_at: approvalStatus === "pending" ? new Date().toISOString() : null,
      workspace_id: user.workspace_id || await personalWorkspaceId(userId),
      network,
      channel_key: channelKeys[network] ?? null,
      title: String(data.title || "").slice(0, 500),
      content: String(contents[network] ?? ""),
      scheduled_at: scheduledAt,
      status:
        data.scheduleMode === "save_in_folder"
          ? "draft"
          : external.includes(network)
          ? "external"
          : "scheduled",
      media,
      tag_ids: Array.isArray(data.tagIds) ? data.tagIds : [],
      options: network === "youtube" ? data.youtube ?? null : null,
    });
  }
  const { data: inserted, error } = await supabaseAdmin
    .from("scheduled_posts")
    .insert(rows)
    .select();
  if (error) throw dbError("scheduled_posts.insert", error);
  for (const post of inserted || []) {
    await writeWorkspaceActivity(workspaceId, userId, "post_created", "post", post.id, {
      network: post.network,
      title: post.title || "",
      approval_status: post.approval_status || "not_required",
    });
  }
  if (approvalStatus === "pending") {
    const { data: approvers, error: approverError } = await supabaseAdmin
      .from("workspace_members")
      .select("user_id")
      .eq("workspace_id", workspaceId)
      .in("role", ["Owner", "Admin"]);
    if (approverError) throw dbError("workspace_members.approvers", approverError);
    const recipients = (approvers || []).map((member) => member.user_id);
    for (const post of inserted || []) {
      await writeWorkspaceNotifications({
        workspaceId,
        actorId: userId,
        type: "post_approval_requested",
        entityType: "post",
        entityId: post.id,
        message: "A post is waiting for your approval.",
        recipientIds: recipients,
      });
    }
  }
  if (data.scheduleMode === "now") {
    for (const post of (inserted || []).filter((item) => item.network === "threads" && item.status === "external" && item.approval_status !== "pending")) {
      // Une vidéo peut demander jusqu'à 2 minutes de traitement chez Threads :
      // on publie en arrière-plan pour ne pas dépasser le délai de la requête
      // (la tâche périodique reprend le post s'il n'a pas pu partir).
      if ((post.media || []).some((item) => item?.kind === "video")) {
        void publishThreadsScheduledPost(post).catch((error) =>
          console.warn("[threads] background publication failed:", post.id, error?.message || error));
        continue;
      }
      const externalId = await publishThreadsScheduledPost(post);
      if (externalId) {
        post.status = "published";
        post.external_id = externalId;
        post.published_at = new Date().toISOString();
      }
    }
    for (const post of (inserted || []).filter((item) => SOCIAL_MANAGED_PROVIDERS.includes(item.network) && item.status === "external" && item.approval_status !== "pending")) {
      const externalId = await publishSocialScheduledPost(post);
      if (externalId) {
        post.status = "published";
        post.external_id = externalId;
        post.published_at = new Date().toISOString();
      }
    }
  }
  sendJson(res, 200, { success: true, posts: inserted });
}

route("GET", "/api/posts/collaboration", async ({ res, url, user }) => {
  const workspaceId = user.workspace_id || await personalWorkspaceId(user.id);
  await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin", "Editor", "Viewer"]);
  const postId = String(url.searchParams.get("post_id") || "").trim();
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(postId)) {
    throw new HttpError(400, "A valid post id is required.", "POST_ID_REQUIRED");
  }
  const { data: post, error: postError } = await supabaseAdmin
    .from("scheduled_posts")
    .select("id,user_id,created_by,assigned_to,approval_status,approval_requested_at,approved_by,approved_at,network,title,content,scheduled_at,status")
    .eq("id", postId)
    .eq("workspace_id", workspaceId)
    .maybeSingle();
  if (postError) throw dbError("scheduled_posts.collaboration", postError);
  if (!post) throw new HttpError(404, "Post not found in this workspace.", "POST_NOT_FOUND");

  const [commentsResult, activityResult] = await Promise.all([
    supabaseAdmin.from("workspace_post_comments")
      .select("id,post_id,author_id,content,created_at,updated_at")
      .eq("workspace_id", workspaceId)
      .eq("post_id", postId)
      .order("created_at", { ascending: true })
      .limit(100),
    supabaseAdmin.from("workspace_activity")
      .select("id,actor_id,action,metadata,created_at")
      .eq("workspace_id", workspaceId)
      .eq("entity_type", "post")
      .eq("entity_id", postId)
      .order("created_at", { ascending: false })
      .limit(30),
  ]);
  if (commentsResult.error) throw dbError("workspace_post_comments.list", commentsResult.error);
  if (activityResult.error) throw dbError("workspace_activity.post list", activityResult.error);

  const profileIds = [
    post.user_id, post.created_by, post.assigned_to, post.approved_by,
    ...(commentsResult.data || []).map((item) => item.author_id),
    ...(activityResult.data || []).map((item) => item.actor_id),
  ];
  const profiles = await getWorkspaceProfileMap(profileIds);
  const profile = (id) => profiles.get(id) || { name: "Stone member", avatar_url: null };

  sendJson(res, 200, {
    success: true,
    post: {
      ...post,
      created_by: post.created_by || post.user_id,
      approval_status: post.approval_status || "not_required",
    },
    comments: (commentsResult.data || []).map((item) => ({
      ...item,
      author_name: profile(item.author_id).name,
      author_avatar_url: profile(item.author_id).avatar_url,
    })),
    activity: (activityResult.data || []).map((item) => ({
      ...item,
      actor_name: profile(item.actor_id).name,
      actor_avatar_url: profile(item.actor_id).avatar_url,
    })),
  }, { "Cache-Control": "no-store, private" });
}, { auth: true });

route("PATCH", "/api/posts/collaboration", async ({ req, res, user }) => {
  const workspaceId = user.workspace_id || await personalWorkspaceId(user.id);
  const body = await getJsonBody(req);
  const postId = String(body.post_id || "").trim();
  const action = String(body.action || "").trim();
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(postId)) {
    throw new HttpError(400, "A valid post id is required.", "POST_ID_REQUIRED");
  }
  const actor = await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin", "Editor", "Viewer"]);
  const { data: post, error: postError } = await supabaseAdmin
    .from("scheduled_posts")
    .select("id,user_id,created_by,assigned_to,approval_status,title,network")
    .eq("id", postId)
    .eq("workspace_id", workspaceId)
    .maybeSingle();
  if (postError) throw dbError("scheduled_posts.collaboration lookup", postError);
  if (!post) throw new HttpError(404, "Post not found in this workspace.", "POST_NOT_FOUND");

  let patch = {};
  let activityAction = "";
  let notificationType = "";
  let notificationMessage = "";
  let recipients = [];

  if (action === "assign") {
    if (!["Owner", "Admin", "Editor"].includes(actor.role)) {
      throw new HttpError(403, "Your role cannot assign posts.", "WORKSPACE_ROLE_FORBIDDEN");
    }
    const assignedTo = body.assigned_to ? String(body.assigned_to) : null;
    if (assignedTo) {
      const targetMembership = await workspaceMembership(workspaceId, assignedTo);
      if (!targetMembership) throw new HttpError(400, "The assignee must be a member of this workspace.", "POST_ASSIGNEE_INVALID");
    }
    patch = { assigned_to: assignedTo };
    activityAction = "post_assigned";
    notificationType = "post_assigned";
    notificationMessage = "A post has been assigned to you.";
    recipients = assignedTo ? [assignedTo] : [];
  } else if (action === "request_approval") {
    if (!["Owner", "Admin", "Editor"].includes(actor.role)) {
      throw new HttpError(403, "Your role cannot request approval.", "WORKSPACE_ROLE_FORBIDDEN");
    }
    patch = {
      approval_status: "pending",
      approval_requested_at: new Date().toISOString(),
      approved_by: null,
      approved_at: null,
    };
    activityAction = "post_approval_requested";
    notificationType = "post_approval_requested";
    notificationMessage = "A post is waiting for your approval.";
    const { data: approvers, error: approverError } = await supabaseAdmin
      .from("workspace_members").select("user_id").eq("workspace_id", workspaceId).in("role", ["Owner", "Admin"]);
    if (approverError) throw dbError("workspace_members.approvers", approverError);
    recipients = (approvers || []).map((member) => member.user_id);
  } else if (action === "approve" || action === "request_changes") {
    if (!["Owner", "Admin"].includes(actor.role)) {
      throw new HttpError(403, "Only an Owner or Admin can review posts.", "WORKSPACE_APPROVAL_FORBIDDEN");
    }
    if (action === "approve") {
      patch = { approval_status: "approved", approved_by: user.id, approved_at: new Date().toISOString() };
      activityAction = "post_approved";
      notificationType = "post_approved";
      notificationMessage = "Your post has been approved.";
    } else {
      patch = { approval_status: "changes_requested", approved_by: null, approved_at: null };
      activityAction = "post_changes_requested";
      notificationType = "post_changes_requested";
      notificationMessage = "Changes have been requested on your post.";
    }
    recipients = [post.created_by || post.user_id, post.assigned_to].filter(Boolean);
  } else {
    throw new HttpError(400, "Unsupported collaboration action.", "POST_COLLABORATION_ACTION_INVALID");
  }

  const { data: updated, error: updateError } = await supabaseAdmin
    .from("scheduled_posts")
    .update(patch)
    .eq("id", postId)
    .eq("workspace_id", workspaceId)
    .select("id,user_id,created_by,assigned_to,approval_status,approval_requested_at,approved_by,approved_at")
    .single();
  if (updateError) throw dbError("scheduled_posts.collaboration update", updateError);

  await writeWorkspaceActivity(workspaceId, user.id, activityAction, "post", postId, {
    ...patch,
    title: post.title || "",
    network: post.network,
  });
  await writeWorkspaceNotifications({
    workspaceId,
    actorId: user.id,
    type: notificationType,
    entityType: "post",
    entityId: postId,
    message: notificationMessage,
    recipientIds: recipients,
  });
  sendJson(res, 200, { success: true, post: updated });
}, { auth: true });

route("POST", "/api/posts/comments", async ({ req, res, user }) => {
  const workspaceId = user.workspace_id || await personalWorkspaceId(user.id);
  await requireWorkspaceRole(workspaceId, user.id, ["Owner", "Admin", "Editor", "Viewer"]);
  const body = await getJsonBody(req);
  const postId = String(body.post_id || "").trim();
  const content = String(body.content || "").trim();
  const mentionedIds = Array.isArray(body.mention_ids)
    ? [...new Set(body.mention_ids.map((value) => String(value || "").trim()).filter(Boolean))].slice(0, 20)
    : [];
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(postId)) {
    throw new HttpError(400, "A valid post id is required.", "POST_ID_REQUIRED");
  }
  if (!content || content.length > 2000) throw new HttpError(400, "Comments must contain between 1 and 2,000 characters.", "COMMENT_INVALID");

  const { data: post, error: postError } = await supabaseAdmin
    .from("scheduled_posts")
    .select("id,user_id,created_by,assigned_to")
    .eq("id", postId)
    .eq("workspace_id", workspaceId)
    .maybeSingle();
  if (postError) throw dbError("scheduled_posts.comment lookup", postError);
  if (!post) throw new HttpError(404, "Post not found in this workspace.", "POST_NOT_FOUND");

  if (mentionedIds.length) {
    const { data: validMembers, error: mentionsError } = await supabaseAdmin
      .from("workspace_members")
      .select("user_id")
      .eq("workspace_id", workspaceId)
      .in("user_id", mentionedIds);
    if (mentionsError) throw dbError("workspace_members.comment mentions", mentionsError);
    const validIds = new Set((validMembers || []).map((member) => member.user_id));
    if (mentionedIds.some((id) => !validIds.has(id))) {
      throw new HttpError(400, "Every mentioned person must belong to this workspace.", "WORKSPACE_MENTION_INVALID");
    }
  }

  const { data: comment, error } = await supabaseAdmin
    .from("workspace_post_comments")
    .insert({ workspace_id: workspaceId, post_id: postId, author_id: user.id, content })
    .select("id,post_id,author_id,content,created_at,updated_at")
    .single();
  if (error) throw dbError("workspace_post_comments.create", error);

  await writeWorkspaceActivity(workspaceId, user.id, "post_comment_added", "post", postId, {
    comment_id: comment.id,
    mention_ids: mentionedIds,
  });
  const mentionedSet = new Set(mentionedIds);
  const involvedRecipients = [post.created_by || post.user_id, post.assigned_to]
    .filter((id) => id && !mentionedSet.has(id));
  await writeWorkspaceNotifications({
    workspaceId,
    actorId: user.id,
    type: "post_comment",
    entityType: "post",
    entityId: postId,
    message: "A new comment was added to a post you are involved in.",
    recipientIds: involvedRecipients,
  });
  await writeWorkspaceNotifications({
    workspaceId,
    actorId: user.id,
    type: "post_mention",
    entityType: "post",
    entityId: postId,
    message: "You were mentioned in a post comment.",
    recipientIds: mentionedIds,
  });
  const profiles = await getWorkspaceProfileMap([user.id]);
  const author = profiles.get(user.id) || { name: "Stone member", avatar_url: null };
  sendJson(res, 201, {
    success: true,
    comment: {
      ...comment,
      author_name: author.name,
      author_avatar_url: author.avatar_url,
    },
  });
}, { auth: true });

route("GET", "/api/posts", async ({ res, url, user }) => {
  let q = supabaseAdmin
    .from("scheduled_posts")
    .select("*")
    .eq("workspace_id", user.workspace_id || await personalWorkspaceId(user.id))
    .not("scheduled_at", "is", null)
    .order("scheduled_at");
  const from = url.searchParams.get("from");
  const to = url.searchParams.get("to");
  if (from) q = q.gte("scheduled_at", from);
  if (to) q = q.lt("scheduled_at", to);
  const { data, error } = await q;
  if (error) throw dbError("scheduled_posts.list", error);
  sendJson(res, 200, { success: true, posts: data });
}, { auth: true });

route("DELETE", "/api/posts", async ({ res, url, user }) => {
  const id = url.searchParams.get("id");
  if (!id) throw new HttpError(400, "Missing post id", "POST_ID_REQUIRED");
  await requireWorkspaceRole(user.workspace_id, user.id, ["Owner", "Admin", "Editor"]);
  const { error } = await supabaseAdmin
    .from("scheduled_posts")
    .delete()
    .eq("id", id)
    .eq("workspace_id", user.workspace_id);
  if (error) throw dbError("scheduled_posts.delete", error);
  sendJson(res, 200, { success: true });
}, { auth: true });

async function publishDueScheduledPosts() {
  const nowIso = new Date().toISOString();
  const refreshBefore = iso(Date.now() + 7 * 86400000);
  const { data: expiringAccounts, error: expiryError } = await supabaseAdmin
    .from("threads_accounts").select("user_id,workspace_id")
    .lte("access_expires_at", refreshBefore).gt("access_expires_at", nowIso).limit(100);
  if (expiryError) console.warn("[threads] token refresh scan failed:", expiryError.message);
  else for (const row of expiringAccounts || []) {
    try { await workspaceRequestContext.run({ userId: row.user_id, workspaceId: row.workspace_id }, () => getThreadsAccount(row.user_id)); }
    catch (error) { console.warn("[threads] background token refresh failed:", row.user_id, error?.message || error); }
  }
  const { data: dueThreads, error: threadsError } = await supabaseAdmin
    .from("scheduled_posts").select("*").eq("network", "threads")
    .eq("status", "external").lte("scheduled_at", nowIso).order("scheduled_at").limit(20);
  if (threadsError) console.warn("[threads] scheduled query failed:", threadsError.message);
  else for (const post of dueThreads || []) {
    try { await workspaceRequestContext.run({ userId: post.user_id, workspaceId: post.workspace_id }, () => publishThreadsScheduledPost(post)); }
    catch (error) { console.warn("[threads] scheduled publication failed:", post.id, error?.message || error); }
  }
  const { data: dueSocial, error: socialError } = await supabaseAdmin
    .from("scheduled_posts").select("*").in("network", SOCIAL_MANAGED_PROVIDERS)
    .eq("status", "external").lte("scheduled_at", nowIso).order("scheduled_at").limit(50);
  if (socialError) console.warn("[social] scheduled query failed:", socialError.message);
  else for (const post of dueSocial || []) {
    try { await publishSocialScheduledPost(post); }
    catch (error) { console.warn("[social] scheduled publication failed:", post.id, error?.message || error); }
  }
  const { error } = await supabaseAdmin.from("scheduled_posts")
    .update({ status: "published", published_at: nowIso })
    .in("status", ["scheduled", "external"])
    .not("approval_status", "in", '("pending","changes_requested")')
    .lte("scheduled_at", nowIso);
  if (error) console.warn("[posts] status refresh failed:", error.message);
}

// ============================================================
// ROUTES — DONNÉES PERSONNELLES (RGPD)
// ============================================================
const USER_EXPORT_TABLES = [
  "scheduled_posts",
  "tags",
  "groups",
  "saved_replies",
  "instagram_accounts",
  "tiktok_accounts",
  "youtube_accounts",
  "pinterest_accounts",
  "threads_accounts",
  "social_accounts",
  "canva_accounts",
  "dropbox_accounts",
  "google_drive_accounts",
  "google_photos_accounts",
  "youtube_comment_reads",
];

function redactExportValue(value) {
  if (Array.isArray(value)) return value.map(redactExportValue);
  if (!value || typeof value !== "object") return value;
  const safe = {};
  for (const [key, nestedValue] of Object.entries(value)) {
    if (/token|secret|password|credential|private.?key|recovery.?code|challenge|authorization|api.?key|session/i.test(key)) continue;
    safe[key] = redactExportValue(nestedValue);
  }
  return safe;
}

function redactExportRow(row) {
  return redactExportValue(row);
}

async function readAllOwnedRows(table, userId) {
  const pageSize = 500;
  const maxRows = 20000;
  const rows = [];
  for (let offset = 0; offset <= maxRows; offset += pageSize) {
    const { data, error } = await supabaseAdmin
      .from(table)
      .select("*")
      .eq("user_id", userId)
      .range(offset, offset + pageSize - 1);
    if (error) {
      if (isSchemaCacheMissingError(error)) {
        return { rows: [], available: false };
      }
      throw dbError(`user data export: ${table}`, error);
    }
    const page = Array.isArray(data) ? data : [];
    if (offset === maxRows && page.length > 0) break;
    rows.push(...page.map(redactExportRow));
    if (page.length < pageSize) return { rows, available: true };
  }
  throw new HttpError(
    413,
    `The export for ${table} exceeds the supported size. Please contact support for a complete export.`,
    "EXPORT_TOO_LARGE"
  );
}

async function revokeConnectedProviderAccessForDeletion(userId) {
  const warnings = [];
  const attempt = async (label, fn) => {
    try {
      await fn();
    } catch (error) {
      warnings.push(label);
      console.warn(`Account deletion: ${label} revocation failed:`, error?.message || error);
    }
  };

  const loadAccount = async (label, loader) => {
    try {
      return await loader();
    } catch (error) {
      warnings.push(`${label}: could not verify/revoke remote authorization`);
      console.warn(`Account deletion: ${label} account lookup failed:`, error?.message || error);
      return null;
    }
  };
  const [tiktok, pinterest, youtube, drive, photos, canva, dropbox, instagram, threads] =
    await Promise.all([
      loadAccount("TikTok", () => getTikTokAccount(userId)),
      loadAccount("Pinterest", () => getPinterestAccount(userId)),
      loadAccount("YouTube", () => getYouTubeAccount(userId)),
      loadAccount("Google Drive", () => getGDriveAccount(userId)),
      loadAccount("Google Photos", () => getGPhotosAccount(userId)),
      loadAccount("Canva", () => getCanvaAccount(userId)),
      loadAccount("Dropbox", () => getDropboxAccount(userId)),
      loadAccount("Instagram", () => getInstagramAccount(userId)),
      loadAccount("Threads", () => getThreadsAccount(userId, { refresh: false })),
    ]);

  if (tiktok?.access_token) {
    await attempt("TikTok", () => tiktokApi("/v2/oauth/revoke/", {
      form: {
        client_key: TIKTOK_CLIENT_KEY,
        client_secret: TIKTOK_CLIENT_SECRET,
        token: tiktok.access_token,
      },
    }));
  }
  if (pinterest) warnings.push("Pinterest: revoke Stone manually in Pinterest account settings");
  for (const [label, account] of [["YouTube", youtube], ["Google Drive", drive], ["Google Photos", photos]]) {
    const tokenToRevoke = account?.refresh_token || account?.access_token;
    if (tokenToRevoke) {
      await attempt(label, () => googleRequest(GOOGLE_REVOKE_URL, {
        method: "POST",
        form: { token: tokenToRevoke },
      }));
    }
  }
  if (canva?.refresh_token || canva?.access_token) {
    await attempt("Canva", () => canvaApi("/oauth/revoke", {
      method: "POST",
      basic: true,
      form: { token: canva.refresh_token || canva.access_token },
    }));
  }
  if (dropbox?.access_token) {
    await attempt("Dropbox", () => dropboxRpc("/auth/token/revoke", {
      token: dropbox.access_token,
    }));
  }
  if (instagram?.access_token) {
    await attempt("Instagram", () => fetchJson(
      `${INSTAGRAM_GRAPH_API}/me/permissions?access_token=${encodeURIComponent(instagram.access_token)}`,
      { method: "DELETE" },
      10_000
    ));
  }
  if (threads) warnings.push("Threads: revoke Stone manually in Threads account settings");
  return warnings;
}

const USER_ACCOUNT_DATA_TABLES = [
  "scheduled_posts",
  "tags",
  "groups",
  "saved_replies",
  "mfa_verified_sessions",
  "webauthn_challenges",
  "webauthn_credentials",
  "youtube_comment_reads",
  "instagram_accounts",
  "tiktok_accounts",
  "youtube_accounts",
  "pinterest_accounts",
  "threads_accounts",
  "canva_accounts",
  "dropbox_accounts",
  "google_drive_accounts",
  "google_photos_accounts",
];

route("DELETE", "/api/user/account", async ({ req, res, user, token }) => {
  enforce(limiterAccount, `account-delete:${user.id}`);
  await requireAal2(user, token);

  const jwt = decodeJwtPayload(token);
  const issuedAt = Number(jwt?.iat);
  const ageSeconds = Date.now() / 1000 - issuedAt;
  if (!Number.isFinite(issuedAt) || ageSeconds < -60 || ageSeconds > 15 * 60) {
    throw new HttpError(
      403,
      "For account deletion, sign in again and retry within 15 minutes.",
      "RECENT_AUTH_REQUIRED"
    );
  }

  const body = await getJsonBody(req);
  if (!["DELETE", "SUPPRIMER"].includes(String(body.confirmation || ""))) {
    throw new HttpError(400, "Explicit account deletion confirmation is required.", "DELETE_CONFIRMATION_REQUIRED");
  }

  // Cancel all billable subscriptions before removing account data. Invoices
  // and legally required billing records remain with Stripe where required.
  let stripeCustomerId = null;
  try {
    stripeCustomerId = await getStripeCustomerId(user);
    const storedSubscriptionStatus = String(user.app_metadata?.subscription?.status || "");
    if (
      !stripeCustomerId &&
      ["active", "trialing", "past_due", "unpaid", "incomplete"].includes(storedSubscriptionStatus)
    ) {
      throw new Error("An active subscription is recorded but its Stripe customer could not be resolved.");
    }
    if (stripeCustomerId) {
      if (!stripe) throw new Error("Stripe is not configured; active subscriptions cannot be checked.");
      let cursor = null;
      do {
        const page = await stripe.subscriptions.list({
          customer: stripeCustomerId,
          status: "all",
          limit: 100,
          ...(cursor ? { starting_after: cursor } : {}),
        });
        for (const subscription of page.data || []) {
          if (!["canceled", "incomplete_expired"].includes(subscription.status)) {
            await stripe.subscriptions.cancel(subscription.id);
          }
        }
        cursor = page.has_more && page.data?.length
          ? page.data[page.data.length - 1].id
          : null;
      } while (cursor);
      await stripe.customers.update(stripeCustomerId, {
        metadata: {
          supabase_user_id: "",
          stone_account_deleted_at: new Date().toISOString(),
        },
      });
    }
  } catch (error) {
    throw new HttpError(
      502,
      "Stone could not verify and cancel the billing subscription. No account data was deleted; contact the billing provider before retrying.",
      "BILLING_CANCELLATION_FAILED"
    );
  }

  const revocationWarnings = await revokeConnectedProviderAccessForDeletion(user.id);

  // Preflight storage inventory before deleting database records.
  const { data: buckets, error: bucketError } = await supabaseAdmin.storage.listBuckets();
  if (bucketError) throw dbError("storage.listBuckets(account deletion)", bucketError);
  const availableBuckets = new Set((buckets || []).flatMap((bucket) => [bucket.id, bucket.name]));
  const storageRemoved = {};
  for (const bucket of ["avatars", POST_MEDIA_BUCKET, TIKTOK_MEDIA_BUCKET]) {
    if (availableBuckets.has(bucket)) {
      storageRemoved[bucket] = await removeUserStoragePrefix(bucket, user.id);
    }
  }

  for (const table of USER_ACCOUNT_DATA_TABLES) {
    const { error } = await supabaseAdmin
      .from(table)
      .delete()
      .eq("user_id", user.id);
    if (error) throw dbError(`account deletion: ${table}`, error);
  }

  try {
    await supabaseAdmin.auth.admin.signOut(token, "global");
  } catch (error) {
    revocationWarnings.push("Stone sessions: global session revocation could not be confirmed");
    console.warn("Account deletion session revocation failed:", error?.message || error);
  }

  const { error: deleteUserError } = await supabaseAdmin.auth.admin.deleteUser(user.id);
  if (deleteUserError) throw dbError("auth.admin.deleteUser(account deletion)", deleteUserError);

  authCacheInvalidateUser(user.id);
  clearTikTokProfileThrottle(user.id);
  dropboxProfileCheckedAt.delete(user.id);

  sendJson(res, 200, {
    success: true,
    deleted: true,
    storage_objects_removed: storageRemoved,
    remote_revocation_warnings: revocationWarnings,
    billing_records_retained: Boolean(stripeCustomerId),
    temporary_tiktok_media_note: "Legacy temporary TikTok files without an owner prefix expire through the existing two-hour cleanup process.",
  }, {
    "Cache-Control": "no-store, private",
    "Pragma": "no-cache",
    "Set-Cookie": clearRefreshCookieHeader(),
  });
}, { auth: true });

route("GET", "/api/user/export", async ({ res, user, token }) => {
  enforce(limiterAccount, `data-export:${user.id}`);
  await requireAal2(user, token);

  const entries = await Promise.all(
    USER_EXPORT_TABLES.map(async (table) => [
      table,
      await readAllOwnedRows(table, user.id),
    ])
  );
  const data = Object.fromEntries(entries.map(([table, result]) => [table, result.rows]));
  const unavailableTables = entries
    .filter(([, result]) => !result.available)
    .map(([table]) => table);
  sendJson(res, 200, {
    success: true,
    format: "stone-personal-data-export",
    version: 1,
    database_tables_complete: unavailableTables.length === 0,
    unavailable_tables: unavailableTables,
    omissions: [
      "Binary media files stored in object storage",
      "Data held directly by connected social platforms",
      "Stripe invoices and payment-method details",
      "Security credentials and OAuth tokens",
    ],
    exported_at: new Date().toISOString(),
    account: {
      id: user.id,
      email: user.email ?? null,
      created_at: user.created_at ?? null,
      email_confirmed_at: user.email_confirmed_at ?? null,
      user_metadata: redactExportValue(user.user_metadata ?? {}),
      billing_subscription: user.app_metadata?.subscription
        ? {
            status: user.app_metadata.subscription.status ?? null,
            plan_key: user.app_metadata.subscription.plan_key ?? null,
            price_id: user.app_metadata.subscription.price_id ?? null,
            current_period_start: user.app_metadata.subscription.current_period_start ?? null,
            current_period_end: user.app_metadata.subscription.current_period_end ?? null,
            cancel_at_period_end: user.app_metadata.subscription.cancel_at_period_end ?? null,
          }
        : null,
    },
    data,
    excluded_security_data: [
      "OAuth access and refresh tokens",
      "MFA recovery codes and verified sessions",
      "WebAuthn private credential material",
    ],
  }, {
    "Cache-Control": "no-store, private",
    "Pragma": "no-cache",
  });
}, { auth: true });

// ============================================================
// ROUTES — UTILISATEUR
// ============================================================
route("GET", "/api/user", ({ res, user }) => {
  sendJson(res, 200, { success: true, user: formatUser(user) });
}, { auth: true });

route("GET", "/api/user/profile", ({ res, user }) => {
  sendJson(res, 200, { success: true, user: formatUser(user) });
}, { auth: true });

route(["PUT", "PATCH"], "/api/user/profile", async ({ req, res, user, token }) => {
  await requireAal2(user, token);
  const body = await getJsonBody(req);
  const metadata = { ...(user.user_metadata || {}) };
  const limitedString = (value, max) => String(value ?? "").slice(0, max);
  if (body.firstName !== undefined || body.first_name !== undefined) {
    metadata.first_name = limitedString(body.firstName ?? body.first_name ?? "", 100);
  }
  if (body.lastName !== undefined || body.last_name !== undefined) {
    metadata.last_name = limitedString(body.lastName ?? body.last_name ?? "", 100);
  }
  if (body.bio !== undefined) metadata.bio = limitedString(body.bio, 500);
  if (body.avatarUrl !== undefined || body.avatar_url !== undefined) {
    const raw = body.avatarUrl ?? body.avatar_url;
    if (raw === null || raw === "" || raw === undefined) {
      metadata.custom_avatar_url = "";
    } else {
      const avatarUrl = limitedString(raw, 1000);
      const ownPrefix = `${SUPABASE_BASE_URL}/storage/v1/object/public/${AVATAR_BUCKET}/${user.id}/`;
      if (!avatarUrl.startsWith(ownPrefix)) {
        throw new HttpError(400, "Invalid avatar URL");
      }
      metadata.custom_avatar_url = avatarUrl;
    }
  }
  const { data, error } = await adminUpdateUser(user.id, { user_metadata: metadata });
  if (error) throw error;

  // The personal workspace is initially named after its owner. Keep that
  // default in sync when the owner changes their profile pseudo, but never
  // overwrite a name that they have deliberately customized.
  const profileNameChanged = body.firstName !== undefined || body.first_name !== undefined
    || body.lastName !== undefined || body.last_name !== undefined;
  if (profileNameChanged) {
    const previousMetadata = user.user_metadata || {};
    const previousDisplayName = [
      previousMetadata.first_name,
      previousMetadata.last_name,
    ].filter(Boolean).join(" ").trim()
      || String(user.email || "").split("@")[0]
      || "Personal workspace";
    const nextDisplayName = [
      metadata.first_name,
      metadata.last_name,
    ].filter(Boolean).join(" ").trim()
      || String(user.email || "").split("@")[0]
      || "Personal workspace";
    const previousName = previousDisplayName.slice(0, 80).trim();
    const nextName = nextDisplayName.slice(0, 80).trim();

    if (previousName && nextName && previousName !== nextName) {
      const { error: workspaceNameError } = await supabaseAdmin
        .from("workspaces")
        .update({ name: nextName, updated_at: new Date().toISOString() })
        .eq("owner_id", user.id)
        .eq("kind", "personal")
        .eq("name", previousName);
      if (workspaceNameError) {
        console.warn("[Stone] Could not sync personal workspace name after profile update:", workspaceNameError.message);
      }

      // The first shared team is created with the owner's pseudo + " team".
      // Update only that untouched default; explicitly renamed teams stay as-is.
      const previousTeamName = `${previousName} team`.slice(0, 80).trim();
      const nextTeamName = `${nextName} team`.slice(0, 80).trim();
      if (previousTeamName && nextTeamName && previousTeamName !== nextTeamName) {
        const { error: teamNameError } = await supabaseAdmin
          .from("workspaces")
          .update({ name: nextTeamName, updated_at: new Date().toISOString() })
          .eq("owner_id", user.id)
          .eq("kind", "shared")
          .eq("name", previousTeamName);
        if (teamNameError) {
          console.warn("[Stone] Could not sync default team name after profile update:", teamNameError.message);
        }
      }
    }
  }

  sendJson(res, 200, { success: true, user: formatUser(data.user) });
}, { auth: true });

route(["PUT", "POST"], "/api/user/password", async ({ req, res, user, token }) => {
  await requireAal2(user, token);
  const body = await getJsonBody(req);
  const currentPassword = String(body.currentPassword ?? body.current_password ?? "").trim();
  const newPassword = String(body.newPassword ?? body.new_password ?? "");
  if (!newPassword) throw new HttpError(400, "New password is required");
  if (newPassword.length < 8) throw new HttpError(400, "New password must contain at least 8 characters");
  if (newPassword.length > 128) throw new HttpError(400, "New password must contain at most 128 characters");
  if (!user.email) throw new HttpError(400, "No email associated with this account");
  const hasPassword = userHasPassword(user);
  if (hasPassword) {
    if (!currentPassword) {
      throw new HttpError(400, "Current password is required", "CURRENT_PASSWORD_REQUIRED");
    }
    enforce(limiterAccount, `password:${user.id}`);
    const { error: verifyError } = await supabase.auth.signInWithPassword({
      email: user.email,
      password: currentPassword,
    });
    if (verifyError) {
      throw new HttpError(401, "Current password is incorrect", "INVALID_CURRENT_PASSWORD");
    }
  } else {
    enforce(limiterAccount, `password-set:${user.id}`);
  }
  const { error } = await adminUpdateUser(user.id, { password: newPassword });
  if (error) {
    if (error.code === "same_password" || error.code === "weak_password") {
      throw new HttpError(400, error.message || "This password cannot be used.", error.code);
    }
    throw error;
  }
  sendJson(res, 200, {
    success: true,
    message: hasPassword ? "Password updated successfully" : "Password set successfully",
  });
}, { auth: true });

route("POST", "/api/user/avatar", async ({ req, res, user, token }) => {
  await requireAal2(user, token);
  enforce(limiterAccount, `avatar:${user.id}`);
  let upload;
  try {
    upload = await parseMultipart(req, { fileField: "avatar", maxSize: MAX_AVATAR_SIZE });
  } catch (error) {
    if (error?.code === "FILE_TOO_LARGE") throw new HttpError(400, "Avatar is too large. Maximum size is 2 MB.");
    if (error?.code === "NO_FILE") throw new HttpError(400, "No 'avatar' file was provided.");
    throw new HttpError(400, "Could not read the uploaded file.");
  }
  const sniffedType = sniffImageType(upload.buffer);
  if (!sniffedType || !ALLOWED_AVATAR_TYPES.includes(sniffedType)) {
    throw new HttpError(400, "Unsupported image format. Use PNG, JPEG, WebP or GIF.");
  }
  const storagePath = `${user.id}/${crypto.randomUUID()}.${AVATAR_EXTENSIONS[sniffedType]}`;
  const { error: storageError } = await supabaseAdmin.storage
    .from(AVATAR_BUCKET)
    .upload(storagePath, upload.buffer, {
      contentType: sniffedType,
      cacheControl: "31536000",
      upsert: false,
    });
  if (storageError) throw storageError;
  const { data: publicUrlData } = supabaseAdmin.storage.from(AVATAR_BUCKET).getPublicUrl(storagePath);
  sendJson(res, 200, { success: true, avatar_url: publicUrlData.publicUrl });
}, { auth: true });

route("DELETE", "/api/user/avatar", async ({ req, res, user, token }) => {
  await requireAal2(user, token);
  const body = await getJsonBody(req);
  const filePathOrUrl = String(body.filePathOrUrl || "").trim();
  if (!filePathOrUrl) throw new HttpError(400, "Missing filePathOrUrl");
  const storagePath = extractAvatarStoragePath(filePathOrUrl);
  if (!storagePath) {
    sendJson(res, 200, { success: true });
    return;
  }
  if (!isOwnedAvatarPath(storagePath, user.id)) {
    throw new HttpError(403, "You can only delete your own avatar");
  }
  const { error } = await supabaseAdmin.storage.from(AVATAR_BUCKET).remove([storagePath]);
  if (error) throw error;
  sendJson(res, 200, { success: true });
}, { auth: true });

// ============================================================
// ROUTES — STRIPE
// ============================================================
route("POST", "/api/stripe/checkout", async ({ req, res, user }) => {
  requireStripe();
  const body = await getJsonBody(req);
  const plan = String(body.plan || "").toLowerCase();
  const period = body.period === "annual" ? "annual" : "monthly";
  const priceId = Object.hasOwn(STRIPE_PRICES, plan) ? STRIPE_PRICES[plan][period] : undefined;
  if (!priceId) {
    const knownPlan = Object.hasOwn(STRIPE_PRICES, plan);
    throw new HttpError(
      400,
      knownPlan
        ? `Plan "${plan}" (${period}) is not configured — missing STRIPE_PRICE_${plan.toUpperCase()}_${period.toUpperCase()}`
        : `Unknown plan or period (plan="${plan.slice(0, 30)}", period="${period}")`
    );
  }
  const customerId = await getStripeCustomerId(user, { create: true });
  const session = await stripe.checkout.sessions.create({
    mode: "subscription",
    customer: customerId,
    line_items: [{ price: priceId, quantity: 1 }],
    allow_promotion_codes: true,
    client_reference_id: user.id,
    success_url: STRIPE_SUCCESS_URL,
    cancel_url: STRIPE_CANCEL_URL,
    subscription_data: { metadata: { supabase_user_id: user.id, plan, period } },
  });
  sendJson(res, 200, { success: true, id: session.id, url: session.url });
}, { auth: true });

route("POST", "/api/stripe/portal", async ({ res, user }) => {
  requireStripe();
  const customerId = await getStripeCustomerId(user);
  if (!customerId) throw new HttpError(400, "No Stripe customer associated with this account");
  const session = await stripe.billingPortal.sessions.create({
    customer: customerId,
    return_url: STRIPE_PORTAL_RETURN_URL,
  });
  sendJson(res, 200, { success: true, url: session.url });
}, { auth: true });

route("GET", "/api/stripe/subscription", async ({ res, user }) => {
  requireStripe();
  const customerId = await getStripeCustomerId(user);
  if (!customerId) {
    sendJson(res, 200, { success: true, subscription: null });
    return;
  }
  const list = await stripe.subscriptions.list({
    customer: customerId,
    status: "all",
    limit: 1,
    expand: ["data.default_payment_method"],
  });
  const sub = list.data[0];
  const customer = await stripe.customers.retrieve(customerId, {
    expand: ["invoice_settings.default_payment_method"],
  });
  const defaultPaymentMethod =
    sub?.default_payment_method ||
    (!customer.deleted ? customer.invoice_settings?.default_payment_method : null);
  const paymentMethod =
    defaultPaymentMethod && typeof defaultPaymentMethod !== "string"
      ? {
          type: defaultPaymentMethod.type || "card",
          brand: defaultPaymentMethod.card?.brand || null,
          last4: defaultPaymentMethod.card?.last4 || null,
          exp_month: defaultPaymentMethod.card?.exp_month || null,
          exp_year: defaultPaymentMethod.card?.exp_year || null,
        }
      : null;
  if (sub) {
    const stored = user.app_metadata?.subscription;
    const fresh = subscriptionSnapshot(sub);
    const changed =
      !stored ||
      stored.id !== fresh.id ||
      stored.status !== fresh.status ||
      stored.price_id !== fresh.price_id ||
      stored.plan_key !== fresh.plan_key ||
      stored.current_period_end !== fresh.current_period_end ||
      stored.cancel_at_period_end !== fresh.cancel_at_period_end;
    if (changed) {
      try {
        await syncSubscriptionToUser(user.id, sub);
      } catch (syncError) {
        console.error("Subscription self-heal failed:", syncError.message);
      }
    }
  }
  const priceId = sub?.items?.data?.[0]?.price?.id || null;
  sendJson(res, 200, {
    success: true,
    subscription: sub
      ? {
          id: sub.id,
          status: sub.status,
          price_id: priceId,
          ...planDetails(priceId, sub.metadata?.plan),
          current_period_start: sub.current_period_start || sub.start_date || sub.created,
          started_at: sub.start_date || sub.created,
          current_period_end: sub.current_period_end,
          cancel_at_period_end: sub.cancel_at_period_end,
          payment_method: paymentMethod,
        }
      : null,
  });
}, { auth: true });

/**
 * Liste uniquement les factures du client Stripe associé à l'utilisateur
 * authentifié. Le clientId n'est jamais accepté depuis le frontend.
 */
route("GET", "/api/stripe/invoices", async ({ res, user }) => {
  requireStripe();
  const customerId = await getStripeCustomerId(user);
  if (!customerId) {
    sendJson(res, 200, { success: true, invoices: [] });
    return;
  }

  const result = await stripe.invoices.list({
    customer: customerId,
    limit: 24,
  });

  const invoices = result.data.map((invoice) => ({
    id: invoice.id,
    number: invoice.number || invoice.id,
    status: invoice.status || "draft",
    currency: invoice.currency,
    total: invoice.total ?? 0,
    amount_paid: invoice.amount_paid ?? 0,
    amount_due: invoice.amount_due ?? 0,
    created: invoice.created,
    period_start: invoice.period_start ?? null,
    period_end: invoice.period_end ?? null,
    description:
      invoice.description ||
      invoice.lines?.data?.[0]?.description ||
      "Abonnement Stone",
    hosted_invoice_url: invoice.hosted_invoice_url || null,
    invoice_pdf: invoice.invoice_pdf || null,
  }));

  sendJson(res, 200, { success: true, invoices });
}, { auth: true });

const processedStripeEvents = createSeenCache(10_000, 24 * 60 * 60 * 1000);
route("POST", "/api/stripe/webhook", async ({ req, res, requestId }) => {
  if (!stripe || !STRIPE_WEBHOOK_SECRET) throw new HttpError(500, "Stripe webhook not configured");
  const signature = req.headers["stripe-signature"];
  if (!signature) throw new HttpError(400, "Missing stripe-signature");
  const rawBody = await getRawBody(req);
  let event;
  try {
    event = stripe.webhooks.constructEvent(rawBody, signature, STRIPE_WEBHOOK_SECRET);
  } catch (webhookError) {
    console.warn(`[${requestId}] Webhook signature verification failed:`, webhookError.message);
    throw new HttpError(400, "Webhook signature verification failed");
  }
  if (processedStripeEvents.has(event.id)) {
    sendJson(res, 200, { received: true, duplicate: true });
    return;
  }
  await withLock(`stripe-event:${event.id}`, () => processStripeEvent(event));
  processedStripeEvents.add(event.id);
  sendJson(res, 200, { received: true });
});

// ============================================================
// ROUTES — TIKTOK
// ============================================================
route("POST", "/api/tiktok/auth/url", async ({ res, user }) => {
  await assertChannelConnectionAllowed(user, "tiktok");
  const params = new URLSearchParams({
    client_key: TIKTOK_CLIENT_KEY,
    scope: TIKTOK_SCOPES,
    response_type: "code",
    redirect_uri: TIKTOK_REDIRECT_URI,
    state: createOAuthState("tiktok", user.id),
  });
  sendJson(res, 200, {
    success: true,
    url: `https://www.tiktok.com/v2/auth/authorize/?${params.toString()}`,
    capabilities: tiktokCapabilities(),
  });
}, { auth: true });

route("POST", "/api/tiktok/auth/callback", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const authCode = assertValidOAuthCallback("tiktok", body, user.id);
  const account = await dedupeCallback(`tiktok:${user.id}:${sha256(authCode)}`, async () => {
    let tokens;
    try {
      tokens = await tiktokApi("/v2/oauth/token/", {
        form: {
          client_key: TIKTOK_CLIENT_KEY,
          client_secret: TIKTOK_CLIENT_SECRET,
          code: authCode,
          grant_type: "authorization_code",
          redirect_uri: TIKTOK_REDIRECT_URI,
        },
      });
    } catch (error) {
      if (error instanceof HttpError && (error.code === "access_denied" || /access_denied/i.test(error.message))) {
        throw new HttpError(403, TIKTOK_SANDBOX
          ? "TikTok refused the connection. In sandbox mode, add the TikTok account as a Sandbox tester."
          : "TikTok refused the connection.", "TIKTOK_ACCESS_DENIED");
      }
      throw error;
    }
    let profile = {};
    try {
      const info = await tiktokApi("/v2/user/info/?fields=open_id,avatar_url,display_name", { method: "GET", token: tokens.access_token });
      profile = info.data?.user || {};
    } catch (profileError) {
      console.warn("TikTok user info error:", profileError.message);
    }
    await saveTikTokTokens(user.id, tokens, {
      display_name: profile.display_name || null,
      avatar_url: profile.avatar_url || null,
    });
    return { display_name: profile.display_name || null, avatar_url: profile.avatar_url || null };
  });
  sendJson(res, 200, { success: true, account, capabilities: tiktokCapabilities() });
}, { auth: true });

route("GET", "/api/tiktok/status", async ({ res, url, user }) => {
  const force = url.searchParams.get("refresh") === "1";
  const { account, needsReconnect } = await refreshTikTokProfile(user.id, { force });
  const usable = Boolean(account) && !needsReconnect;
  sendJson(res, 200, {
    success: true,
    connected: usable,
    needs_reconnect: needsReconnect || undefined,
    account: usable
      ? { display_name: account.display_name, avatar_url: account.avatar_url, scope: account.scope }
      : null,
    capabilities: tiktokCapabilities(),
  });
}, { auth: true });

route("DELETE", "/api/tiktok/disconnect", async ({ res, user }) => {
  const account = await getTikTokAccount(user.id);
  if (account) {
    if (account.access_token) {
      try {
        await tiktokApi("/v2/oauth/revoke/", {
          form: { client_key: TIKTOK_CLIENT_KEY, client_secret: TIKTOK_CLIENT_SECRET, token: account.access_token },
        });
      } catch (revokeError) {
        console.warn("TikTok revoke error:", revokeError.message);
      }
    }
    const { error } = await supabaseAdmin.from("tiktok_accounts").delete().eq("workspace_id", user.workspace_id);
    if (error) throw error;
    clearTikTokProfileThrottle(user.id);
  }
  sendJson(res, 200, { success: true });
}, { auth: true });

route("GET", "/api/tiktok/creator-info", async ({ res, user }) => {
  const accessToken = await getValidTikTokToken(user.id);
  const result = await tiktokApi("/v2/post/publish/creator_info/query/", { token: accessToken, json: {} });
  sendJson(res, 200, { success: true, creator: result.data, capabilities: tiktokCapabilities() });
}, { auth: true });

route("POST", "/api/tiktok/publish", async ({ req, res, user }) => {
  enforce(limiterPublish, `tiktok:${user.id}`);
  const declared = Number(req.headers["content-length"] || 0);
  if (declared > MAX_VIDEO_SIZE + 1024 * 1024) {
    throw tooLargeError(`Video is too large. Maximum size is ${MAX_VIDEO_SIZE / 1024 / 1024} MB.`);
  }
  const accessToken = await getValidTikTokToken(user.id);
  await acquireVideoSlot();
  try {
    let upload;
    try {
      upload = await parseMultipart(req, { fileField: "video", maxSize: MAX_VIDEO_SIZE });
    } catch (error) {
      if (error?.code === "FILE_TOO_LARGE") throw new HttpError(400, `Video is too large. Maximum size is ${MAX_VIDEO_SIZE / 1024 / 1024} MB.`);
      if (error?.code === "NO_FILE") throw new HttpError(400, "No 'video' file was provided.");
      throw error instanceof HttpError ? error : new HttpError(400, "Could not read the uploaded file.");
    }
    const mimeType = sniffVideoType(upload.buffer);
    if (!mimeType) throw new HttpError(400, "Unsupported format. Use MP4, MOV or WebM.");
    const requestedMode = upload.fields.mode === "draft" ? "draft" : "direct";
    const mode = resolveVideoMode(requestedMode);
    const chunking = computeChunking(upload.buffer.length);
    const sourceInfo = {
      source: "FILE_UPLOAD",
      video_size: upload.buffer.length,
      chunk_size: chunking.chunkSize,
      total_chunk_count: chunking.totalChunks,
    };
    const init = await initTikTokPublish(accessToken, mode, upload.fields, sourceInfo);
    await uploadVideoToTikTok(init.data.upload_url, upload.buffer, mimeType, chunking);
    sendJson(res, 200, {
      success: true,
      mode,
      requested_mode: requestedMode,
      forced_privacy_level: mode === "direct" ? resolvePrivacy(upload.fields.privacy_level) : null,
      sandbox: TIKTOK_SANDBOX,
      publish_id: init.data.publish_id,
    });
  } finally {
    releaseVideoSlot();
  }
}, { auth: true });

route("POST", "/api/tiktok/publish_url", async ({ req, res, user }) => {
  enforce(limiterPublish, `tiktok:${user.id}`);
  const body = await getJsonBody(req);
  const videoUrl = String(body.videoUrl || "").trim();
  if (!/^https:\/\//i.test(videoUrl) || videoUrl.length > 2048) {
    throw new HttpError(400, "videoUrl must be a valid https URL");
  }
  const requestedMode = body.mode === "draft" ? "draft" : "direct";
  const mode = resolveVideoMode(requestedMode);
  const accessToken = await getValidTikTokToken(user.id);
  const init = await initTikTokPublish(accessToken, mode, body, {
    source: "PULL_FROM_URL",
    video_url: videoUrl,
  });
  sendJson(res, 200, {
    success: true,
    mode,
    requested_mode: requestedMode,
    forced_privacy_level: mode === "direct" ? resolvePrivacy(body.privacy_level) : null,
    sandbox: TIKTOK_SANDBOX,
    publish_id: init.data.publish_id,
  });
}, { auth: true });

route("POST", "/api/tiktok/publish/photos", async ({ req, res, user }) => {
  if (!PUBLIC_API_URL) throw new HttpError(500, "Photo publishing is not configured (PUBLIC_API_URL missing)", "PUBLIC_API_URL_MISSING");
  if (!PUBLIC_API_URL.startsWith("https://")) throw new HttpError(500, "PUBLIC_API_URL must use https", "PUBLIC_API_URL_NOT_HTTPS");
  if (publicApiLooksLikeFrontend()) throw new HttpError(500, "PUBLIC_API_URL points to the frontend instead of the API server", "PUBLIC_API_URL_WRONG_HOST");
  enforce(limiterPublish, `tiktok:${user.id}`);
  const declared = Number(req.headers["content-length"] || 0);
  if (declared > MAX_PHOTOS_TOTAL + 1024 * 1024) {
    throw tooLargeError(`Photos are too large. Maximum total size is ${MAX_PHOTOS_TOTAL / 1024 / 1024} MB.`);
  }
  const accessToken = await getValidTikTokToken(user.id);
  await acquireVideoSlot();
  let storedNames = [];
  try {
    let upload;
    try {
      upload = await parseMultipartFiles(req, { fileField: "photos", maxFiles: MAX_TIKTOK_PHOTOS, maxFileSize: MAX_PHOTO_SIZE });
    } catch (error) {
      if (error?.code === "FILE_TOO_LARGE") throw new HttpError(400, `Each photo must be under ${MAX_PHOTO_SIZE / 1024 / 1024} MB.`);
      if (error?.code === "TOO_MANY_FILES") throw new HttpError(400, `TikTok carousels are limited to ${MAX_TIKTOK_PHOTOS} photos.`);
      if (error?.code === "NO_FILE") throw new HttpError(400, "No photos were provided.");
      throw error instanceof HttpError ? error : new HttpError(400, "Could not read the uploaded files.");
    }
    const photos = [];
    let totalSize = 0;
    for (const file of upload.files) {
      const type = sniffImageType(file.buffer);
      if (type !== "image/jpeg" && type !== "image/webp") {
        throw new HttpError(400, "Unsupported image format. TikTok accepts JPEG and WebP.");
      }
      totalSize += file.buffer.length;
      photos.push({ buffer: file.buffer, type });
    }
    if (totalSize > MAX_PHOTOS_TOTAL) {
      throw tooLargeError(`Photos are too large. Maximum total size is ${MAX_PHOTOS_TOTAL / 1024 / 1024} MB.`);
    }
    const fields = upload.fields;
    const requestedMode = fields.mode === "draft" ? "draft" : "direct";
    const mode = resolvePhotoMode(requestedMode);
    const postInfo = buildPhotoPostInfo(mode, fields);
    const requestedCover = Number.parseInt(fields.cover_index, 10);
    const coverIndex = Math.min(Math.max((Number.isFinite(requestedCover) ? requestedCover : 1) - 1, 0), photos.length - 1);
    storedNames = await storeTikTokPhotos(photos, user.id);
    upload = null;
    const imageUrls = storedNames.map((name) => `${PUBLIC_API_URL}/api/media/tiktok/${name}`);
    await probePublicPhotos(imageUrls);
    const init = await initTikTokPhotoPublish(accessToken, mode, postInfo, imageUrls, coverIndex);
    sendJson(res, 200, {
      success: true,
      mode,
      requested_mode: requestedMode,
      sandbox: TIKTOK_SANDBOX,
      publish_id: init.data.publish_id,
      photo_count: photos.length,
    });
  } catch (error) {
    if (storedNames.length > 0) await removeTikTokPhotos(storedNames);
    throw error;
  } finally {
    releaseVideoSlot();
  }
}, { auth: true });

route("GET", "/api/tiktok/publish/status", async ({ res, url, user }) => {
  const publishId = url.searchParams.get("publish_id");
  if (!isValidTikTokPublishId(publishId)) throw new HttpError(400, "Missing or invalid publish_id");
  const accessToken = await getValidTikTokToken(user.id);
  const result = await tiktokApi("/v2/post/publish/status/fetch/", { token: accessToken, json: { publish_id: publishId } });
  sendJson(res, 200, { success: true, ...result.data });
}, { auth: true });

// ============================================================
// TIKTOK WEBHOOK
// ============================================================
const MAX_TIKTOK_WEBHOOK_BODY = 64 * 1024;
const TIKTOK_WEBHOOK_DEDUPE_TTL_MS = 24 * 60 * 60 * 1000;
const TIKTOK_WEBHOOK_DEDUPE_MAX = 5_000;
const TIKTOK_REVOKE_SKEW_SEC = 5;
const processedTikTokWebhooks = createSeenCache(TIKTOK_WEBHOOK_DEDUPE_MAX, TIKTOK_WEBHOOK_DEDUPE_TTL_MS);

function parseTikTokSignatureHeader(header) {
  if (typeof header !== "string" || header.length > 512) return null;
  let timestamp = null;
  let signature = null;
  for (const part of header.split(",")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    if (key === "t" && timestamp === null) timestamp = value;
    else if (key === "s" && signature === null) signature = value;
  }
  if (!timestamp || !/^\d{1,12}$/.test(timestamp)) return null;
  if (!signature || !/^[a-f0-9]{64}$/i.test(signature)) return null;
  return { timestamp, signature: signature.toLowerCase() };
}

function verifyTikTokWebhookSignature(rawBody, header, secret, toleranceSec = TIKTOK_WEBHOOK_TOLERANCE_SEC, nowMs = Date.now()) {
  if (!secret) return { ok: false, reason: "secret_missing" };
  const parsed = parseTikTokSignatureHeader(header);
  if (!parsed) return { ok: false, reason: "malformed_header" };
  const expected = crypto.createHmac("sha256", secret).update(parsed.timestamp + ".").update(rawBody).digest();
  const received = Buffer.from(parsed.signature, "hex");
  if (received.length !== expected.length || !crypto.timingSafeEqual(received, expected)) {
    return { ok: false, reason: "bad_signature" };
  }
  if (toleranceSec > 0) {
    const skewSec = Math.abs(nowMs / 1000 - Number(parsed.timestamp));
    if (skewSec > toleranceSec) return { ok: false, reason: "timestamp_out_of_tolerance" };
  }
  return { ok: true, timestamp: Number(parsed.timestamp) };
}

async function handleTikTokAuthorizationRemoved(payload, requestId) {
  const openId = payload.user_openid;
  if (typeof openId !== "string" || !/^[A-Za-z0-9._:-]{1,256}$/.test(openId)) {
    throw new HttpError(400, "Invalid user_openid", "INVALID_PAYLOAD");
  }
  const createTime = payload.create_time;
  if (!Number.isSafeInteger(createTime) || createTime <= 0) {
    throw new HttpError(400, "Invalid create_time", "INVALID_PAYLOAD");
  }
  const cutoff = new Date((createTime + TIKTOK_REVOKE_SKEW_SEC) * 1000).toISOString();
  const { data, error } = await supabaseAdmin
    .from("tiktok_accounts")
    .delete()
    .eq("open_id", openId)
    .eq("workspace_id", await workspaceIdForUser(userId))
    .lte("updated_at", cutoff)
    .select("user_id");
  if (error) throw new Error("tiktok_accounts cleanup failed: " + error.message);
  if (Array.isArray(data)) {
    for (const row of data) {
      if (row?.user_id) clearTikTokProfileThrottle(row.user_id);
    }
  }
  console.log(`[${requestId}] [tiktok:webhook] authorization.removed comptes_supprimés=${data ? data.length : 0}`);
}

const TIKTOK_ACK_ONLY_EVENTS = new Set([
  "video.upload.failed",
  "video.publish.completed",
  "portability.download.ready",
]);

route("POST", "/api/tiktok/webhook", async ({ req, res, requestId }) => {
  const rawBody = await readBody(req, MAX_TIKTOK_WEBHOOK_BODY);
  const check = verifyTikTokWebhookSignature(rawBody, req.headers["tiktok-signature"], TIKTOK_CLIENT_SECRET);
  if (!check.ok) {
    console.warn(`[${requestId}] [tiktok:webhook] rejeté (${check.reason})`);
    throw new HttpError(401, "Invalid webhook signature", "INVALID_SIGNATURE");
  }
  let payload;
  try {
    payload = JSON.parse(rawBody.toString("utf8"));
  } catch {
    throw new HttpError(400, "Invalid JSON", "INVALID_JSON");
  }
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new HttpError(400, "Invalid payload", "INVALID_PAYLOAD");
  }
  const eventName = payload.event;
  if (typeof eventName !== "string" || eventName.length > 100 || !/^[A-Za-z0-9_.]+$/.test(eventName)) {
    throw new HttpError(400, "Invalid event", "INVALID_PAYLOAD");
  }
  if (typeof payload.client_key === "string" && payload.client_key !== TIKTOK_CLIENT_KEY) {
    sendJson(res, 200, { received: true, ignored: true });
    return;
  }
  const dedupeKey = sha256(rawBody.toString("utf8"));
  if (processedTikTokWebhooks.has(dedupeKey)) {
    sendJson(res, 200, { received: true, duplicate: true });
    return;
  }
  if (eventName === "authorization.removed") {
    await handleTikTokAuthorizationRemoved(payload, requestId);
  } else if (TIKTOK_ACK_ONLY_EVENTS.has(eventName)) {
    console.log(`[${requestId}] [tiktok:webhook] ${eventName} reçu`);
  } else {
    console.warn(`[${requestId}] [tiktok:webhook] événement inconnu : ${eventName.slice(0, 60)}`);
  }
  processedTikTokWebhooks.add(dedupeKey);
  sendJson(res, 200, { received: true });
});

// ============================================================
// PINTEREST ROUTES
// ============================================================
route("POST", "/api/pinterest/auth/url", async ({ res, user }) => {
  await assertChannelConnectionAllowed(user, "pinterest");
  const params = new URLSearchParams({
    client_id: PINTEREST_APP_ID,
    redirect_uri: PINTEREST_REDIRECT_URI,
    response_type: "code",
    scope: PINTEREST_SCOPES,
    state: createOAuthState("pinterest", user.id),
  });
  sendJson(res, 200, { success: true, url: `${PINTEREST_AUTH_URL}?${params.toString()}` });
}, { auth: true });

route("POST", "/api/pinterest/auth/callback", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const authCode = assertValidOAuthCallback("pinterest", body, user.id);
  const account = await dedupeCallback(`pinterest:${user.id}:${sha256(authCode)}`, async () => {
    const tokens = await pinterestApi("/oauth/token", {
      method: "POST",
      base: PINTEREST_OAUTH_BASE,
      basic: true,
      form: { grant_type: "authorization_code", code: authCode, redirect_uri: PINTEREST_REDIRECT_URI },
    });
    if (!tokens?.access_token) {
      throw new HttpError(502, "Pinterest returned an invalid token response", "PINTEREST_BAD_TOKEN_RESPONSE");
    }
    let profile = {};
    try {
      profile = await pinterestApi("/user_account", { token: tokens.access_token });
    } catch (profileError) {
      console.warn("Pinterest user_account error:", profileError.message);
    }
    await savePinterestTokens(user.id, tokens, {
      username: profile.username || null,
      avatar_url: profile.profile_image || null,
      account_type: profile.account_type || null,
    });
    return {
      display_name: profile.username || null,
      avatar_url: profile.profile_image || null,
      account_type: profile.account_type || null,
    };
  });
  sendJson(res, 200, { success: true, connected: true, account });
}, { auth: true });

route("POST", "/api/pinterest/auth/token", async ({ req, res, user }) => {
  await assertChannelConnectionAllowed(user, "pinterest");
  if (env("PINTEREST_ALLOW_MANUAL_TOKEN") !== "1") {
    throw new HttpError(403, "Manual token connection is disabled");
  }
  const body = await getJsonBody(req);
  const accessToken = String(body.access_token || "").trim();
  if (!accessToken || accessToken.length > 4096) throw new HttpError(400, "Missing access_token");
  let profile;
  try {
    profile = await pinterestApi("/user_account", { token: accessToken });
  } catch (profileError) {
    throw new HttpError(400, `Invalid Pinterest token: ${profileError.message}`);
  }
  await savePinterestTokens(user.id, {
    access_token: accessToken,
    refresh_token: null,
    expires_in: 29 * 24 * 60 * 60,
    refresh_token_expires_in: 29 * 24 * 60 * 60,
  }, {
    username: profile.username || null,
    avatar_url: profile.profile_image || null,
    account_type: profile.account_type || null,
  });
  sendJson(res, 200, {
    success: true,
    connected: true,
    account: {
      display_name: profile.username || null,
      avatar_url: profile.profile_image || null,
      account_type: profile.account_type || null,
    },
  });
}, { auth: true });

route("GET", "/api/pinterest/status", async ({ res, user }) => {
  const account = await getPinterestAccount(user.id);
  const usable = pinterestAccountMatchesEnv(account);
  sendJson(res, 200, {
    success: true,
    connected: usable,
    account: usable
      ? { display_name: account.username, avatar_url: account.avatar_url, account_type: account.account_type, scope: account.scope }
      : null,
    ...(account && !usable ? { needs_reconnect: true } : {}),
  });
}, { auth: true });

route("DELETE", "/api/pinterest/disconnect", async ({ res, user }) => {
  const { error } = await supabaseAdmin.from("pinterest_accounts").delete().eq("workspace_id", user.workspace_id);
  if (error) throw error;
  sendJson(res, 200, { success: true });
}, { auth: true });

// ============================================================
// YOUTUBE ROUTES
// ============================================================
route("POST", "/api/youtube/auth/url", async ({ res, user }) => {
  await assertChannelConnectionAllowed(user, "youtube");
  const params = new URLSearchParams({
    client_id: YOUTUBE_CLIENT_ID,
    redirect_uri: YOUTUBE_REDIRECT_URI,
    response_type: "code",
    scope: YOUTUBE_SCOPES,
    access_type: "offline",
    prompt: "consent",
    include_granted_scopes: "true",
    state: createOAuthState("youtube", user.id),
  });
  sendJson(res, 200, { success: true, url: `${GOOGLE_AUTH_URL}?${params.toString()}` });
}, { auth: true });

route("POST", "/api/youtube/auth/callback", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const authCode = assertValidOAuthCallback("youtube", body, user.id);
  const account = await dedupeCallback(`youtube:${user.id}:${sha256(authCode)}`, async () => {
    const tokens = await googleRequest(GOOGLE_TOKEN_URL, {
      method: "POST",
      form: {
        client_id: YOUTUBE_CLIENT_ID,
        client_secret: YOUTUBE_CLIENT_SECRET,
        code: authCode,
        grant_type: "authorization_code",
        redirect_uri: YOUTUBE_REDIRECT_URI,
      },
    });
    let channel = null;
    try {
      channel = await fetchYouTubeChannel(tokens.access_token);
    } catch (channelError) {
      console.warn("YouTube channels error:", channelError.message);
    }
    if (!channel) {
      try {
        await googleRequest(GOOGLE_REVOKE_URL, {
          method: "POST",
          form: { token: tokens.refresh_token || tokens.access_token },
        });
      } catch {
        // ignore
      }
      throw new HttpError(400, "No YouTube channel found on this Google account. Create a channel on youtube.com, then try again.");
    }
    await saveYouTubeTokens(user.id, {
      ...tokens,
      refresh_token_expires_in: tokens.refresh_token_expires_in ?? null,
    }, {
      channel_id: channel.id,
      channel_title: channel.title || null,
      custom_url: channel.customUrl || null,
      avatar_url: channel.avatarUrl || null,
    });
    return { display_name: channel.title || null, avatar_url: channel.avatarUrl || null };
  });
  sendJson(res, 200, { success: true, connected: true, account });
}, { auth: true });

route("POST", "/api/youtube/publish", async ({ req, res, user }) => {
  enforce(limiterPublish, `youtube:${user.id}`);
  const declared = Number(req.headers["content-length"] || 0);
  if (declared > MAX_VIDEO_SIZE + 1024 * 1024) {
    throw tooLargeError(`Video is too large. Maximum size is ${MAX_VIDEO_SIZE / 1024 / 1024} MB.`);
  }
  const accessToken = await getValidYouTubeToken(user.id);
  await acquireVideoSlot();
  try {
    let upload;
    try {
      upload = await parseMultipart(req, { fileField: "video", maxSize: MAX_VIDEO_SIZE });
    } catch (error) {
      if (error?.code === "FILE_TOO_LARGE") throw new HttpError(400, `Video is too large. Maximum size is ${MAX_VIDEO_SIZE / 1024 / 1024} MB.`);
      if (error?.code === "NO_FILE") throw new HttpError(400, "No 'video' file was provided.");
      throw error instanceof HttpError ? error : new HttpError(400, "Could not read the uploaded file.");
    }
    const mimeType = sniffVideoType(upload.buffer);
    if (!mimeType) throw new HttpError(400, "Unsupported format. Use MP4, MOV or WebM.");
    const { privacy, publishAt, metadata, notifySubscribers } = buildYouTubeMetadata(upload.fields);
    const uploadUrl = await initYouTubeUpload(accessToken, metadata, upload.buffer.length, mimeType, notifySubscribers);
    const video = await uploadVideoToYouTube(uploadUrl, upload.buffer, mimeType);
    if (!video?.id) throw new HttpError(502, "YouTube did not confirm the upload", "YOUTUBE_NO_VIDEO_ID");
    const actualPrivacy = video.status?.privacyStatus || null;
    const privacyLocked = !publishAt && privacy !== "private" && actualPrivacy === "private";
    sendJson(res, 200, {
      success: true,
      video_id: video.id,
      url: `https://www.youtube.com/watch?v=${video.id}`,
      privacy_status: actualPrivacy,
      requested_privacy: privacy,
      publish_at: publishAt,
      upload_status: video.status?.uploadStatus || null,
      privacy_locked: privacyLocked,
    });
  } finally {
    releaseVideoSlot();
  }
}, { auth: true });

route("GET", "/api/youtube/status", async ({ res, user }) => {
  const account = await getYouTubeAccount(user.id);
  sendJson(res, 200, {
    success: true,
    connected: Boolean(account),
    account: account
      ? {
          display_name: account.channel_title,
          avatar_url: account.avatar_url,
          custom_url: account.custom_url,
          scope: account.scope,
          can_publish: String(account.scope || "").split(/[\s,]+/).includes(YOUTUBE_UPLOAD_SCOPE),
        }
      : null,
  });
}, { auth: true });

route("DELETE", "/api/youtube/disconnect", async ({ res, user }) => {
  const account = await getYouTubeAccount(user.id);
  if (account) {
    const tokenToRevoke = account.refresh_token || account.access_token;
    if (tokenToRevoke) {
      try {
        await googleRequest(GOOGLE_REVOKE_URL, {
          method: "POST",
          form: { token: tokenToRevoke },
        });
      } catch (revokeError) {
        console.warn("YouTube revoke error:", revokeError.message);
      }
    }
    const { error } = await supabaseAdmin.from("youtube_accounts").delete().eq("workspace_id", user.workspace_id);
    if (error) throw error;
  }
  sendJson(res, 200, { success: true });
}, { auth: true });

// ------------------------------------------------------------
// YOUTUBE — ROUTE INSIGHTS
// ------------------------------------------------------------
route("GET", "/api/youtube/insights", async ({ res, url, user }) => {
  enforce(limiterYouTubeRead, `youtube-insights:${user.id}`);

  const startParam = url.searchParams.get("start");
  const endParam = url.searchParams.get("end");

  if (!startParam || !endParam) {
    throw new HttpError(400, "Missing start or end date", "MISSING_DATES");
  }

  const startDate = new Date(startParam);
  const endDate = new Date(endParam);

  if (isNaN(startDate.getTime()) || isNaN(endDate.getTime())) {
    throw new HttpError(400, "Invalid date format. Use YYYY-MM-DD", "INVALID_DATE_FORMAT");
  }

  const startStr = startDate.toISOString().split("T")[0];
  let endObj = new Date(endDate);

  const today = new Date();
  const todayStr = today.toISOString().split("T")[0];
  const endStrRaw = endObj.toISOString().split("T")[0];

  if (endStrRaw > todayStr) {
    endObj = today;
  }
  const endStr = endObj.toISOString().split("T")[0];

  if (startDate > endObj) {
    throw new HttpError(400, "Start date must be before end date", "INVALID_DATE_RANGE");
  }

  const diffTime = Math.abs(endObj - startDate);
  const diffDays = Math.ceil(diffTime / (1000 * 60 * 60 * 24));
  if (diffDays > 366) {
    throw new HttpError(400, "Period cannot exceed 366 days", "PERIOD_TOO_LONG");
  }

  const cacheKey = `${user.id}:${startStr}:${endStr}`;
  const cached = getCachedInsights(cacheKey);
  if (cached) {
    sendJson(res, 200, cached);
    return;
  }

  const account = await getYouTubeAccount(user.id);
  if (!account) {
    throw new HttpError(404, "YouTube non connecté", "YOUTUBE_NOT_CONNECTED");
  }

  const scopes = String(account.scope || "").split(/[\s,]+/).filter(Boolean);
  if (!scopes.includes(YOUTUBE_ANALYTICS_SCOPE)) {
    throw new HttpError(
      403,
      "Reconnecte ta chaîne YouTube pour autoriser les statistiques",
      "YOUTUBE_SCOPE_MISSING"
    );
  }

  const token = await getValidYouTubeToken(user.id);

  try {
    const [analyticsReport, channelData] = await Promise.all([
      (async () => {
        const params = new URLSearchParams({
          ids: "channel==MINE",
          startDate: startStr,
          endDate: endStr,
          dimensions: "day",
          metrics: "views,likes,comments,shares,estimatedMinutesWatched,subscribersGained,subscribersLost",
          sort: "day",
        });
        return googleRequest(`${YOUTUBE_ANALYTICS_API}?${params.toString()}`, { token });
      })(),
      (async () => {
        const params = new URLSearchParams({
          part: "statistics,contentDetails",
          mine: "true",
        });
        return googleRequest(`${YOUTUBE_API_BASE}/channels?${params.toString()}`, { token });
      })(),
    ]);

    const channelItem = channelData.items?.[0];
    const subscriberCount = channelItem?.statistics?.hiddenSubscriberCount
      ? 0
      : Number(channelItem?.statistics?.subscriberCount || 0);

    const uploadsPlaylistId = channelItem?.contentDetails?.relatedPlaylists?.uploads;

    const rows = analyticsReport.rows || [];
    const headers = analyticsReport.columnHeaders || [];

    const colIndex = {};
    headers.forEach((h, i) => { colIndex[h.name] = i; });

    const daysResult = [];
    const currentDay = new Date(startStr);
    const finalDay = new Date(endStr);

    const dataMap = new Map();
    for (const row of rows) {
      const dateKey = row[colIndex["day"]];
      if (dateKey) {
        dataMap.set(dateKey, {
          views: Number(row[colIndex["views"]] || 0),
          likes: Number(row[colIndex["likes"]] || 0),
          comments: Number(row[colIndex["comments"]] || 0),
          shares: Number(row[colIndex["shares"]] || 0),
          watch_minutes: Number(row[colIndex["estimatedMinutesWatched"]] || 0),
          subscribers_gained: Number(row[colIndex["subscribersGained"]] || 0),
          subscribers_lost: Number(row[colIndex["subscribersLost"]] || 0),
        });
      }
    }

    while (currentDay <= finalDay) {
      const dateStr = currentDay.toISOString().split("T")[0];
      const dayData = dataMap.get(dateStr) || {
        views: 0, likes: 0, comments: 0, shares: 0,
        watch_minutes: 0, subscribers_gained: 0, subscribers_lost: 0
      };

      daysResult.push({
        date: dateStr,
        ...dayData,
      });

      currentDay.setDate(currentDay.getDate() + 1);
    }

    let videosResult = [];
    if (uploadsPlaylistId) {
      videosResult = await fetchVideosInPeriod(token, uploadsPlaylistId, startStr, endStr);
    }

    const responsePayload = {
      success: true,
      subscribers: subscriberCount,
      impressions: 0,
      days: daysResult,
      videos: videosResult,
    };

    setCachedInsights(cacheKey, responsePayload);
    sendJson(res, 200, responsePayload);

  } catch (error) {
    if (error instanceof HttpError) throw error;

    const msg = error?.message || "Unknown error";
    if (msg.includes("insufficientPermissions") || msg.includes("permission")) {
      throw new HttpError(403, "Reconnecte ta chaîne YouTube pour autoriser les statistiques", "YOUTUBE_SCOPE_MISSING");
    }
    if (msg.includes("quota") || msg.includes("Quota")) {
      throw new HttpError(429, "Quota YouTube dépassé, réessaie plus tard", "QUOTA_EXCEEDED");
    }

    throw upstreamError("YouTube Analytics", error);
  }
}, { auth: true });

// ------------------------------------------------------------
// YOUTUBE — ROUTES DE LECTURE (vidéos + commentaires)
// ------------------------------------------------------------
route("GET", "/api/youtube/videos", async ({ res, url, user }) => {
  enforce(limiterYouTubeRead, `youtube-read:${user.id}`);
  const { token, channelId } = await getYouTubeReader(user.id);
  const pageToken = url.searchParams.get("pageToken");
  const uploadsPlaylistId = `UU${channelId.slice(2)}`;
  const playlist = await youtubeGet(
    "/playlistItems",
    {
      part: "contentDetails",
      playlistId: uploadsPlaylistId,
      maxResults: "50",
      ...(pageToken ? { pageToken: String(pageToken).slice(0, 2048) } : {}),
    },
    token
  );
  const ids = (playlist.items || [])
    .map((i) => i.contentDetails?.videoId)
    .filter((id) => typeof id === "string" && YOUTUBE_ID_PATTERN.test(id));
  let videos = [];
  if (ids.length > 0) {
    const data = await youtubeGet(
      "/videos",
      { part: "snippet,statistics,status", id: ids.join(","), maxResults: "50" },
      token
    );
    videos = (data.items || []).map((v) => {
      const publishAt = v.status?.publishAt || null;
      const privacyStatus = v.status?.privacyStatus || null;

      let status;
      if (publishAt && new Date(publishAt).getTime() > Date.now()) {
        status = "scheduled";
      } else if (privacyStatus === "private") {
        status = "private";
      } else {
        status = "published";
      }

      return {
        id: v.id,
        title: v.snippet?.title || "",
        thumbnail:
          v.snippet?.thumbnails?.medium?.url || v.snippet?.thumbnails?.default?.url || null,
        published_at: v.snippet?.publishedAt || null,
        comment_count: Number(v.statistics?.commentCount || 0),
        status,
      };
    });
  }
  sendJson(res, 200, {
    success: true,
    videos,
    next_page_token: playlist.nextPageToken || null,
  });
}, { auth: true });

route("GET", "/api/youtube/comments", async ({ res, url, user }) => {
  enforce(limiterYouTubeRead, `youtube-read:${user.id}`);
  const filter = url.searchParams.get("filter") || "all";
  if (!YOUTUBE_COMMENT_FILTERS.has(filter)) {
    throw new HttpError(400, "Invalid filter", "INVALID_FILTER");
  }
  const videoId = url.searchParams.get("videoId");
  if (videoId && !YOUTUBE_ID_PATTERN.test(videoId)) {
    throw new HttpError(400, "Invalid videoId", "INVALID_VIDEO_ID");
  }
  const pageToken = url.searchParams.get("pageToken");
  const { token, channelId } = await getYouTubeReader(user.id, { comments: true });
  const params = {
    part: "snippet,replies",
    maxResults: "50",
    order: "time",
    textFormat: "plainText",
    ...(videoId ? { videoId } : { allThreadsRelatedToChannelId: channelId }),
    ...(pageToken ? { pageToken: String(pageToken).slice(0, 2048) } : {}),
  };
  let data;
  try {
    data = await youtubeGet("/commentThreads", params, token);
  } catch (error) {
    if (error instanceof HttpError && error.code === "commentsDisabled") {
      sendJson(res, 200, { success: true, comments: [], next_page_token: null });
      return;
    }
    throw error;
  }
  const threads = (data.items || []).map((item) => formatYouTubeThread(item, channelId));
  const readSet = await getReadCommentIds(user.id, threads.map((t) => t.id));
  const comments = threads
    .map((c) => ({ ...c, is_read: c.is_own || readSet.has(c.id) }))
    .filter((c) => {
      if (filter === "all") return true;
      if (filter === "unread") return !c.is_read;
      if (c.is_own) return false;
      return filter === "answered" ? c.answered : !c.answered;
    });
  sendJson(res, 200, {
    success: true,
    comments,
    next_page_token: data.nextPageToken || null,
  });
}, { auth: true });

route("POST", "/api/youtube/comments/reply", async ({ req, res, user }) => {
  enforce(limiterYouTubeWrite, `youtube-write:${user.id}`);
  const body = await getJsonBody(req);
  const parentId = String(body.parentId ?? "").trim();
  const text = String(body.text ?? "").trim();
  if (!YOUTUBE_COMMENT_ID_PATTERN.test(parentId)) {
    throw new HttpError(400, "Invalid comment id", "INVALID_COMMENT_ID");
  }
  if (!text) throw new HttpError(400, "Reply cannot be empty", "REPLY_EMPTY");
  if (text.length > 10_000) throw new HttpError(400, "Reply is too long", "REPLY_TOO_LONG");
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(text)) {
    throw new HttpError(400, "Invalid reply", "REPLY_INVALID");
  }
  const { token, channelId } = await getYouTubeReader(user.id, { comments: true });
  let result;
  try {
    result = await fetchJson(
      `${YOUTUBE_API_BASE}/comments?part=snippet`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: "application/json",
          "Content-Type": "application/json; charset=UTF-8",
        },
        body: JSON.stringify({ snippet: { parentId, textOriginal: text } }),
      },
      20_000
    );
  } catch (error) {
    throw upstreamError("YouTube", error);
  }
  if (!result.response.ok) throw youtubeApiError(result.response.status, result.data);
  try {
    await supabaseAdmin
      .from("youtube_comment_reads")
      .upsert(
        { user_id: user.id, comment_id: parentId, read_at: new Date().toISOString() },
        { onConflict: "user_id,comment_id" }
      );
  } catch {
    // ignore
  }
  sendJson(res, 200, { success: true, reply: formatYouTubeReply(result.data, channelId) });
}, { auth: true });

route("POST", "/api/youtube/comments/read", async ({ req, res, user }) => {
  enforce(limiterYouTubeWrite, `youtube-write:${user.id}`);
  const body = await getJsonBody(req);
  const ids = Array.isArray(body.ids) ? [...new Set(body.ids.map(String))] : [];
  if (
    ids.length === 0 ||
    ids.length > 200 ||
    !ids.every((id) => YOUTUBE_COMMENT_ID_PATTERN.test(id))
  ) {
    throw new HttpError(400, "Invalid comment ids", "INVALID_COMMENT_IDS");
  }
  const read = body.read !== false;
  const unavailable = () =>
    new HttpError(503, "Read state is not available yet (missing table)", "COMMENT_READS_UNAVAILABLE");
  if (read) {
    const now = new Date().toISOString();
    const { error } = await supabaseAdmin
      .from("youtube_comment_reads")
      .upsert(
        ids.map((comment_id) => ({ user_id: user.id, comment_id, read_at: now })),
        { onConflict: "user_id,comment_id" }
      );
    if (error) {
      if (isSchemaCacheMissingError(error)) throw unavailable();
      throw dbError("youtube_comment_reads.upsert", error);
    }
  } else {
    const { error } = await supabaseAdmin
      .from("youtube_comment_reads")
      .delete()
      .eq("user_id", user.id)
      .in("comment_id", ids);
    if (error) {
      if (isSchemaCacheMissingError(error)) throw unavailable();
      throw dbError("youtube_comment_reads.delete", error);
    }
  }
  sendJson(res, 200, { success: true });
}, { auth: true });

// ============================================================
// GOOGLE DRIVE ROUTES
// ============================================================
route("POST", "/api/googledrive/auth/url", ({ res, user }) => {
  const params = new URLSearchParams({
    client_id: GDRIVE_CLIENT_ID,
    redirect_uri: GDRIVE_REDIRECT_URI,
    response_type: "code",
    scope: GDRIVE_SCOPES,
    access_type: "offline",
    prompt: "consent",
    include_granted_scopes: "true",
    state: createOAuthState("googledrive", user.id),
  });
  sendJson(res, 200, { success: true, url: `${GOOGLE_AUTH_URL}?${params.toString()}` });
}, { auth: true });

route("POST", "/api/googledrive/auth/callback", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const authCode = assertValidOAuthCallback("googledrive", body, user.id);
  const account = await dedupeCallback(`googledrive:${user.id}:${sha256(authCode)}`, async () => {
    const tokens = await googleRequest(GOOGLE_TOKEN_URL, {
      method: "POST",
      form: {
        client_id: GDRIVE_CLIENT_ID,
        client_secret: GDRIVE_CLIENT_SECRET,
        code: authCode,
        grant_type: "authorization_code",
        redirect_uri: GDRIVE_REDIRECT_URI,
      },
    });
    if (!tokens?.access_token) {
      throw new HttpError(502, "Google returned an invalid token response", "GDRIVE_BAD_TOKEN_RESPONSE");
    }
    const grantedScopes = String(tokens.scope || "").split(/[\s,]+/);
    if (!grantedScopes.some((s) => s.startsWith("https://www.googleapis.com/auth/drive"))) {
      throw new HttpError(400, "Google Drive access was not granted. Please accept the Drive permission.", "GDRIVE_SCOPE_MISSING");
    }
    let profile = {};
    try {
      const about = await gdriveRequest(
        `${GDRIVE_API}/about?fields=user(displayName,emailAddress,photoLink)`,
        { token: tokens.access_token }
      );
      profile = about.user || {};
    } catch (profileError) {
      console.warn("Google Drive profile error:", profileError.message);
    }
    const extra = {
      display_name: profile.displayName || null,
      email: profile.emailAddress || null,
      avatar_url: profile.photoLink || null,
    };
    await saveGDriveTokens(user.id, tokens, extra);
    return { display_name: extra.display_name, email: extra.email, avatar_url: extra.avatar_url };
  });
  sendJson(res, 200, { success: true, connected: true, account });
}, { auth: true });

route("GET", "/api/googledrive/status", async ({ res, user }) => {
  const account = await getGDriveAccount(user.id);
  sendJson(res, 200, {
    success: true,
    connected: Boolean(account),
    account: account
      ? {
          display_name: account.display_name,
          email: account.email,
          avatar_url: account.avatar_url,
          scope: account.scope,
        }
      : null,
  });
}, { auth: true });

route("DELETE", "/api/googledrive/disconnect", async ({ res, user }) => {
  const account = await getGDriveAccount(user.id);
  if (account) {
    const tokenToRevoke = account.refresh_token || account.access_token;
    if (tokenToRevoke) {
      try {
        await googleRequest(GOOGLE_REVOKE_URL, { method: "POST", form: { token: tokenToRevoke } });
      } catch (revokeError) {
        console.warn("Google Drive revoke error:", revokeError.message);
      }
    }
    const { error } = await supabaseAdmin.from("google_drive_accounts").delete().eq("workspace_id", user.workspace_id);
    if (error) throw error;
  }
  sendJson(res, 200, { success: true });
}, { auth: true });

route("GET", "/api/googledrive/files", async ({ res, url, user }) => {
  enforce(limiterGDrive, `gdrive:${user.id}`);
  const folderId = parseGDriveFolderId(url.searchParams.get("folderId"));
  const pageToken = url.searchParams.get("pageToken");
  const token = await getValidGDriveToken(user.id);
  const params = new URLSearchParams({
    q: `'${folderId}' in parents and trashed = false`,
    fields: "nextPageToken,files(id,name,mimeType,size,modifiedTime,webViewLink,iconLink)",
    orderBy: "folder,name",
    pageSize: "100",
  });
  if (pageToken) params.set("pageToken", String(pageToken).slice(0, 2048));
  const data = await gdriveRequest(`${GDRIVE_API}/files?${params.toString()}`, { token });
  sendJson(res, 200, {
    success: true,
    entries: (data.files || []).map((f) => ({
      type: f.mimeType === "application/vnd.google-apps.folder" ? "folder" : "file",
      id: f.id,
      name: f.name,
      mime_type: f.mimeType,
      size: f.size ? Number(f.size) : null,
      modified: f.modifiedTime ?? null,
      link: f.webViewLink ?? null,
    })),
    next_page_token: data.nextPageToken || null,
    has_more: Boolean(data.nextPageToken),
  });
}, { auth: true });

route("POST", "/api/googledrive/upload", async ({ req, res, user }) => {
  enforce(limiterPublish, `gdrive:${user.id}`);
  const declared = Number(req.headers["content-length"] || 0);
  if (declared > MAX_GDRIVE_UPLOAD + 1024 * 1024) {
    throw tooLargeError(`File is too large. Maximum size is ${MAX_GDRIVE_UPLOAD / 1024 / 1024} MB.`);
  }
  const accessToken = await getValidGDriveToken(user.id);
  await acquireVideoSlot();
  try {
    let upload;
    try {
      upload = await parseMultipart(req, { fileField: "file", maxSize: MAX_GDRIVE_UPLOAD });
    } catch (error) {
      if (error?.code === "FILE_TOO_LARGE") throw new HttpError(400, `File is too large. Maximum size is ${MAX_GDRIVE_UPLOAD / 1024 / 1024} MB.`);
      if (error?.code === "NO_FILE") throw new HttpError(400, "No 'file' was provided.");
      throw error instanceof HttpError ? error : new HttpError(400, "Could not read the uploaded file.");
    }
    const folderId = parseGDriveFolderId(upload.fields.folder_id);
    const safeName = (upload.fileName || "file").replace(/[\\/\u0000-\u001f]/g, "_").slice(0, 200) || "file";
    const mime = /^[\w.+-]+\/[\w.+-]+$/.test(upload.mimeType) ? upload.mimeType : "application/octet-stream";
    const boundary = `stone-${crypto.randomBytes(12).toString("hex")}`;
    const metadata = { name: safeName, ...(folderId !== "root" ? { parents: [folderId] } : {}) };
    const multipartBody = Buffer.concat([
      Buffer.from(
        `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${JSON.stringify(metadata)}\r\n` +
        `--${boundary}\r\nContent-Type: ${mime}\r\n\r\n`
      ),
      upload.buffer,
      Buffer.from(`\r\n--${boundary}--`),
    ]);
    const data = await gdriveRequest(
      `${GDRIVE_UPLOAD_URL}?uploadType=multipart&fields=id,name,mimeType,size,webViewLink`,
      {
        method: "POST",
        token: accessToken,
        headers: { "Content-Type": `multipart/related; boundary=${boundary}` },
        body: multipartBody,
        timeoutMs: 120_000,
      }
    );
    sendJson(res, 200, {
      success: true,
      file: {
        id: data.id,
        name: data.name,
        mime_type: data.mimeType,
        size: data.size ? Number(data.size) : null,
        link: data.webViewLink || null,
      },
    });
  } finally {
    releaseVideoSlot();
  }
}, { auth: true });

// ============================================================
// GOOGLE PHOTOS ROUTES
// ============================================================
route("POST", "/api/googlephotos/auth/url", ({ res, user }) => {
  const params = new URLSearchParams({
    client_id: GPHOTOS_CLIENT_ID,
    redirect_uri: GPHOTOS_REDIRECT_URI,
    response_type: "code",
    scope: GPHOTOS_SCOPES,
    access_type: "offline",
    prompt: "consent",
    state: createOAuthState("googlephotos", user.id),
  });
  sendJson(res, 200, { success: true, url: `${GOOGLE_AUTH_URL}?${params.toString()}` });
}, { auth: true });

route("POST", "/api/googlephotos/auth/callback", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const authCode = assertValidOAuthCallback("googlephotos", body, user.id);
  const account = await dedupeCallback(`googlephotos:${user.id}:${sha256(authCode)}`, async () => {
    const tokens = await googleRequest(GOOGLE_TOKEN_URL, {
      method: "POST",
      form: {
        client_id: GPHOTOS_CLIENT_ID,
        client_secret: GPHOTOS_CLIENT_SECRET,
        code: authCode,
        grant_type: "authorization_code",
        redirect_uri: GPHOTOS_REDIRECT_URI,
      },
    });
    if (!tokens?.access_token) {
      throw new HttpError(502, "Google returned an invalid token response", "GPHOTOS_BAD_TOKEN_RESPONSE");
    }
    const granted = String(tokens.scope || "").split(/[\s,]+/);
    if (!granted.includes(GPHOTOS_SCOPES)) {
      throw new HttpError(400, "Google Photos access was not granted. Please accept the permission.", "GPHOTOS_SCOPE_MISSING");
    }
    await saveGPhotosTokens(user.id, tokens);
    return { display_name: null, email: null, avatar_url: null };
  });
  sendJson(res, 200, { success: true, connected: true, account });
}, { auth: true });

route("GET", "/api/googlephotos/status", async ({ res, user }) => {
  const account = await getGPhotosAccount(user.id);
  sendJson(res, 200, {
    success: true,
    connected: Boolean(account),
    account: account ? { display_name: account.display_name, scope: account.scope } : null,
  });
}, { auth: true });

route("DELETE", "/api/googlephotos/disconnect", async ({ res, user }) => {
  const account = await getGPhotosAccount(user.id);
  if (account) {
    const tokenToRevoke = account.refresh_token || account.access_token;
    if (tokenToRevoke) {
      try {
        await googleRequest(GOOGLE_REVOKE_URL, { method: "POST", form: { token: tokenToRevoke } });
      } catch (e) {
        console.warn("Google Photos revoke error:", e.message);
      }
    }
    const { error } = await supabaseAdmin.from("google_photos_accounts").delete().eq("workspace_id", user.workspace_id);
    if (error) throw error;
  }
  sendJson(res, 200, { success: true });
}, { auth: true });

route("POST", "/api/googlephotos/picker/session", async ({ res, user }) => {
  enforce(limiterGPhotos, `gphotos:${user.id}`);
  const token = await getValidGPhotosToken(user.id);
  const session = await gphotosPicker("/sessions", { method: "POST", token, json: {} });
  if (!session?.id || !session?.pickerUri) {
    throw new HttpError(502, "Google Photos did not return a session", "GPHOTOS_NO_SESSION");
  }
  sendJson(res, 200, {
    success: true,
    session_id: session.id,
    picker_uri: `${String(session.pickerUri).replace(/\/+$/, "")}/autoclose`,
    poll_interval_ms: Number.parseInt(session.pollingConfig?.pollInterval, 10) * 1000 || 3000,
    timeout_ms: Number.parseInt(session.pollingConfig?.timeoutIn, 10) * 1000 || 5 * 60 * 1000,
  });
}, { auth: true });

route("GET", "/api/googlephotos/picker/session", async ({ res, url, user }) => {
  enforce(limiterGPhotos, `gphotos:${user.id}`);
  const sessionId = parseGPhotosSessionId(url.searchParams.get("sessionId"));
  const token = await getValidGPhotosToken(user.id);
  const session = await gphotosPicker(`/sessions/${encodeURIComponent(sessionId)}`, { token });
  sendJson(res, 200, { success: true, media_items_set: Boolean(session.mediaItemsSet) });
}, { auth: true });

route("GET", "/api/googlephotos/picker/items", async ({ res, url, user }) => {
  enforce(limiterGPhotos, `gphotos:${user.id}`);
  const sessionId = parseGPhotosSessionId(url.searchParams.get("sessionId"));
  const pageToken = url.searchParams.get("pageToken");
  const token = await getValidGPhotosToken(user.id);
  const params = new URLSearchParams({ sessionId, pageSize: "100" });
  if (pageToken) params.set("pageToken", String(pageToken).slice(0, 2048));
  const data = await gphotosPicker(`/mediaItems?${params.toString()}`, { token });
  sendJson(res, 200, {
    success: true,
    items: (data.mediaItems || []).map((m) => ({
      id: m.id,
      type: m.type,
      name: m.mediaFile?.filename || m.id,
      mime_type: m.mediaFile?.mimeType || null,
      base_url: m.mediaFile?.baseUrl || null,
      width: m.mediaFile?.mediaFileMetadata?.width ?? null,
      height: m.mediaFile?.mediaFileMetadata?.height ?? null,
    })),
    next_page_token: data.nextPageToken || null,
  });
}, { auth: true });

route("POST", "/api/googlephotos/picker/download", async ({ req, res, user }) => {
  enforce(limiterGPhotos, `gphotos:${user.id}`);
  const body = await getJsonBody(req);
  let baseUrl;
  try {
    baseUrl = new URL(String(body.baseUrl || ""));
  } catch {
    throw new HttpError(400, "Invalid baseUrl", "INVALID_GPHOTOS_URL");
  }
  if (baseUrl.protocol !== "https:" || !isGoogleMediaHost(baseUrl.hostname)) {
    throw new HttpError(400, "Invalid baseUrl", "INVALID_GPHOTOS_URL");
  }
  const isVideo = body.type === "VIDEO";
  const token = await getValidGPhotosToken(user.id);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 120_000);
  let upstream;
  let buffer;
  try {
    upstream = await fetch(`${baseUrl.toString()}${isVideo ? "=dv" : "=d"}`, {
      headers: { Authorization: `Bearer ${token}` },
      signal: controller.signal,
    });
    if (!upstream.ok) {
      throw new HttpError(
        upstream.status === 401 ? 409 : 502,
        "Could not download this media from Google Photos",
        "GPHOTOS_DOWNLOAD_FAILED"
      );
    }
    const declared = Number(upstream.headers.get("content-length") || 0);
    if (declared > MAX_GPHOTOS_DOWNLOAD) throw tooLargeError("This media is too large.");
    buffer = Buffer.from(await upstream.arrayBuffer());
  } catch (error) {
    if (error instanceof HttpError) throw error;
    throw upstreamError("Google Photos", error);
  } finally {
    clearTimeout(timer);
  }
  if (buffer.length > MAX_GPHOTOS_DOWNLOAD) throw tooLargeError("This media is too large.");
  const type = sniffImageType(buffer) || sniffVideoType(buffer) || "application/octet-stream";
  res.writeHead(200, {
    "Content-Type": type,
    "Content-Length": buffer.length,
    "Cache-Control": "no-store",
  });
  res.end(buffer);
}, { auth: true });

route("DELETE", "/api/googlephotos/picker/session", async ({ res, url, user }) => {
  const sessionId = parseGPhotosSessionId(url.searchParams.get("sessionId"));
  const token = await getValidGPhotosToken(user.id);
  try {
    await gphotosPicker(`/sessions/${encodeURIComponent(sessionId)}`, { method: "DELETE", token });
  } catch (e) {
    console.warn("Google Photos session delete:", e.message);
  }
  sendJson(res, 200, { success: true });
}, { auth: true });

// ============================================================
// CANVA ROUTES
// ============================================================
route("POST", "/api/canva/auth/url", ({ res, user }) => {
  const state = createOAuthState("canva", user.id);
  const params = new URLSearchParams({
    response_type: "code",
    client_id: CANVA_CLIENT_ID,
    redirect_uri: CANVA_REDIRECT_URI,
    scope: CANVA_SCOPES,
    code_challenge: createCanvaPkce(state),
    code_challenge_method: "S256",
    state,
  });
  sendJson(res, 200, { success: true, url: `${CANVA_AUTH_URL}?${params.toString()}` });
}, { auth: true });

route("POST", "/api/canva/auth/callback", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const authCode = assertValidOAuthCallback("canva", body, user.id);
  const state = String(body.state);
  await dedupeCallback(`canva:${user.id}:${sha256(authCode)}`, async () => {
    const verifier = takeCanvaVerifier(state);
    if (!verifier) throw new HttpError(400, "Invalid or expired state", "OAUTH_STATE_INVALID");
    const tokens = await canvaApi("/oauth/token", {
      method: "POST",
      basic: true,
      form: { grant_type: "authorization_code", code: authCode, code_verifier: verifier, redirect_uri: CANVA_REDIRECT_URI },
    });
    if (!tokens?.access_token) {
      throw new HttpError(502, "Canva returned an invalid token response", "CANVA_BAD_TOKEN_RESPONSE");
    }
    let displayName = null;
    try {
      const profile = await canvaApi("/users/me/profile", { token: tokens.access_token });
      displayName = profile.profile?.display_name || null;
    } catch (profileError) {
      console.warn("Canva profile error:", profileError.message);
    }
    await saveCanvaTokens(user.id, tokens, { display_name: displayName });
  });
  sendJson(res, 200, { success: true, connected: true });
}, { auth: true });

route("GET", "/api/canva/status", async ({ res, user }) => {
  const account = await getCanvaAccount(user.id);
  sendJson(res, 200, {
    success: true,
    connected: Boolean(account),
    account: account ? { display_name: account.display_name } : null,
  });
}, { auth: true });

route("DELETE", "/api/canva/disconnect", async ({ res, user }) => {
  const account = await getCanvaAccount(user.id);
  if (account) {
    const tokenToRevoke = account.refresh_token || account.access_token;
    if (tokenToRevoke) {
      try {
        await canvaApi("/oauth/revoke", { method: "POST", basic: true, form: { token: tokenToRevoke } });
      } catch (revokeError) {
        console.warn("Canva revoke error:", revokeError.message);
      }
    }
    const { error } = await supabaseAdmin.from("canva_accounts").delete().eq("workspace_id", user.workspace_id);
    if (error) throw error;
  }
  sendJson(res, 200, { success: true });
}, { auth: true });

route("POST", "/api/canva/designs", async ({ req, res, user }) => {
  enforce(limiterCanva, `canva:${user.id}`);
  const body = await getJsonBody(req);
  const width = Number(body.width);
  const height = Number(body.height);
  const valid = (n) => Number.isInteger(n) && n >= 40 && n <= 8000;
  if (!valid(width) || !valid(height)) throw new HttpError(400, "Invalid design size (40 to 8000 px).");
  const title = String(body.title || "Stone post").slice(0, 255);
  const token = await getValidCanvaToken(user.id);
  const data = await canvaApi("/designs", {
    method: "POST",
    token,
    json: { design_type: { type: "custom", width, height }, title },
  });
  const design = data.design;
  if (!design?.id || !design.urls?.edit_url) throw new HttpError(502, "Canva did not return a design", "CANVA_NO_DESIGN");
  sendJson(res, 200, { success: true, design_id: design.id, edit_url: design.urls.edit_url });
}, { auth: true });

const CANVA_EXPORT_MAX_PAGES = 10;
const CANVA_EXPORT_MAX_TOTAL = 30 * 1024 * 1024;

route("POST", "/api/canva/export", async ({ req, res, user }) => {
  enforce(limiterCanva, `canva:${user.id}`);
  const body = await getJsonBody(req);
  const designId = String(body.design_id || "");
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(designId)) throw new HttpError(400, "Invalid design_id");
  const token = await getValidCanvaToken(user.id);
  const created = await canvaApi("/exports", {
    method: "POST",
    token,
    json: { design_id: designId, format: { type: "png" } },
  });
  const jobId = created.job?.id;
  if (!jobId) throw new HttpError(502, "Canva did not start the export", "CANVA_NO_EXPORT_JOB");
  let urls = null;
  for (let attempt = 0; attempt < 30; attempt++) {
    await delay(1000);
    const poll = await canvaApi(`/exports/${encodeURIComponent(jobId)}`, { token });
    const job = poll.job;
    if (job?.status === "success") {
      urls = Array.isArray(job.urls) ? job.urls : [];
      break;
    }
    if (job?.status === "failed") {
      throw new HttpError(502, job.error?.message || "Canva could not export this design.", "CANVA_EXPORT_FAILED");
    }
  }
  if (!urls) throw new HttpError(504, "Canva export timed out, please retry", "CANVA_EXPORT_TIMEOUT");
  const pages = [];
  let total = 0;
  for (const fileUrl of urls.slice(0, CANVA_EXPORT_MAX_PAGES)) {
    if (typeof fileUrl !== "string" || !fileUrl.startsWith("https://")) continue;
    let download;
    try {
      download = await fetch(fileUrl);
    } catch (error) {
      throw upstreamError("Canva", error);
    }
    if (!download.ok) throw new HttpError(502, "Could not download the exported design", "CANVA_DOWNLOAD_FAILED");
    const buffer = Buffer.from(await download.arrayBuffer());
    const mime = sniffImageType(buffer);
    if (mime !== "image/png" && mime !== "image/jpeg") continue;
    total += buffer.length;
    if (total > CANVA_EXPORT_MAX_TOTAL) throw tooLargeError("The exported design is too large.");
    pages.push({ mime, data: buffer.toString("base64") });
  }
  if (pages.length === 0) throw new HttpError(502, "Canva returned no image", "CANVA_EMPTY_EXPORT");
  sendJson(res, 200, { success: true, pages });
}, { auth: true });

// ============================================================
// DROPBOX ROUTES
// ============================================================
route("POST", "/api/dropbox/auth/url", ({ res, user }) => {
  const params = new URLSearchParams({
    client_id: DROPBOX_APP_KEY,
    redirect_uri: DROPBOX_REDIRECT_URI,
    response_type: "code",
    token_access_type: "offline",
    scope: DROPBOX_SCOPES,
    state: createOAuthState("dropbox", user.id),
  });
  sendJson(res, 200, { success: true, url: `${DROPBOX_AUTH_URL}?${params.toString()}` });
}, { auth: true });

route("POST", "/api/dropbox/auth/callback", async ({ req, res, user }) => {
  const body = await getJsonBody(req);
  const authCode = assertValidOAuthCallback("dropbox", body, user.id);
  const account = await dedupeCallback(`dropbox:${user.id}:${sha256(authCode)}`, async () => {
    const tokens = await dropboxToken({
      grant_type: "authorization_code",
      code: authCode,
      redirect_uri: DROPBOX_REDIRECT_URI,
    });
    if (!tokens?.access_token) {
      throw new HttpError(502, "Dropbox returned an invalid token response", "DROPBOX_BAD_TOKEN_RESPONSE");
    }
    let profile = {};
    try {
      profile = await dropboxRpc("/users/get_current_account", { token: tokens.access_token });
    } catch (profileError) {
      console.warn("Dropbox profile error:", profileError.message);
    }
    const extra = {
      display_name: profile.name?.display_name || null,
      email: profile.email || null,
      avatar_url: profile.profile_photo_url || null,
    };
    await saveDropboxTokens(user.id, tokens, extra);
    return { display_name: extra.display_name, email: extra.email, avatar_url: extra.avatar_url };
  });
  sendJson(res, 200, { success: true, connected: true, account });
}, { auth: true });

const dropboxProfileCheckedAt = new Map();
const DROPBOX_PROFILE_REFRESH_MS = 30 * 60 * 1000;
const DROPBOX_PROFILE_RETRY_MS = 60 * 1000;

async function refreshDropboxProfile(userId, account) {
  const incomplete = !account.avatar_url || !account.display_name || !account.email;
  const interval = incomplete ? DROPBOX_PROFILE_RETRY_MS : DROPBOX_PROFILE_REFRESH_MS;
  const now = Date.now();
  if (now - (dropboxProfileCheckedAt.get(userId) || 0) < interval) return account;
  if (dropboxProfileCheckedAt.size > 10_000) {
    dropboxProfileCheckedAt.delete(dropboxProfileCheckedAt.keys().next().value);
  }
  dropboxProfileCheckedAt.set(userId, now);
  try {
    const token = await getValidDropboxToken(userId);
    const profile = await dropboxRpc("/users/get_current_account", { token });
    if (!profile?.account_id) return account;
    const update = {
      display_name: profile.name?.display_name || null,
      email: profile.email || null,
      avatar_url: profile.profile_photo_url || null,
    };
    const { error } = await supabaseAdmin
      .from("dropbox_accounts")
      .update(update)
      .eq("workspace_id", await workspaceIdForUser(userId));
    if (error) {
      console.warn("Dropbox profile update error:", error.message);
      return account;
    }
    return { ...account, ...update };
  } catch (error) {
    console.warn("Dropbox profile refresh error:", error?.message || error);
    return account;
  }
}

route("GET", "/api/dropbox/status", async ({ res, user }) => {
  let account = await getDropboxAccount(user.id);
  if (account) account = await refreshDropboxProfile(user.id, account);
  sendJson(res, 200, {
    success: true,
    connected: Boolean(account),
    account: account
      ? {
          display_name: account.display_name,
          email: account.email,
          avatar_url: account.avatar_url,
          scope: account.scope,
        }
      : null,
  });
}, { auth: true });

route("DELETE", "/api/dropbox/disconnect", async ({ res, user }) => {
  const account = await getDropboxAccount(user.id);
  if (account) {
    try {
      const accessToken = await getValidDropboxToken(user.id);
      await dropboxRpc("/auth/token/revoke", { token: accessToken });
    } catch (revokeError) {
      console.warn("Dropbox revoke error:", revokeError.message);
    }
    const { error } = await supabaseAdmin
      .from("dropbox_accounts")
      .delete()
      .eq("workspace_id", user.workspace_id);
    if (error) throw error;
    dropboxProfileCheckedAt.delete(user.id);
  }
  sendJson(res, 200, { success: true });
}, { auth: true });

route("GET", "/api/dropbox/files", async ({ res, url, user }) => {
  enforce(limiterDropbox, `dropbox:${user.id}`);
  const path = parseDropboxPath(url.searchParams.get("path"), { allowRoot: true });
  const cursor = url.searchParams.get("cursor");
  const token = await getValidDropboxToken(user.id);
  const data = cursor
    ? await dropboxRpc("/files/list_folder/continue", { token, json: { cursor: String(cursor).slice(0, 2048) } })
    : await dropboxRpc("/files/list_folder", { token, json: { path, limit: 100, include_deleted: false } });
  sendJson(res, 200, {
    success: true,
    entries: (data.entries || []).map((e) => ({
      type: e[".tag"],
      id: e.id,
      name: e.name,
      path: e.path_display,
      size: e.size ?? null,
      modified: e.server_modified ?? null,
    })),
    cursor: data.cursor,
    has_more: Boolean(data.has_more),
  });
}, { auth: true });

route("GET", "/api/dropbox/temporary-link", async ({ res, url, user }) => {
  enforce(limiterDropbox, `dropbox:${user.id}`);
  const path = parseDropboxPath(url.searchParams.get("path"));
  const token = await getValidDropboxToken(user.id);
  const data = await dropboxRpc("/files/get_temporary_link", { token, json: { path } });
  sendJson(res, 200, { success: true, link: data.link, name: data.metadata?.name });
}, { auth: true });

route("POST", "/api/dropbox/upload", async ({ req, res, user }) => {
  enforce(limiterPublish, `dropbox:${user.id}`);
  const declared = Number(req.headers["content-length"] || 0);
  if (declared > MAX_DROPBOX_UPLOAD + 1024 * 1024) {
    throw tooLargeError(`File is too large. Maximum size is ${MAX_DROPBOX_UPLOAD / 1024 / 1024} MB.`);
  }
  const accessToken = await getValidDropboxToken(user.id);
  await acquireVideoSlot();
  try {
    let upload;
    try {
      upload = await parseMultipart(req, { fileField: "file", maxSize: MAX_DROPBOX_UPLOAD });
    } catch (error) {
      if (error?.code === "FILE_TOO_LARGE") throw new HttpError(400, `File is too large. Maximum size is ${MAX_DROPBOX_UPLOAD / 1024 / 1024} MB.`);
      if (error?.code === "NO_FILE") throw new HttpError(400, "No 'file' was provided.");
      throw error instanceof HttpError ? error : new HttpError(400, "Could not read the uploaded file.");
    }
    const folder = parseDropboxPath(upload.fields.path, { allowRoot: true });
    const safeName = (upload.fileName || "file").replace(/[\\/\u0000-\u001f]/g, "_").slice(0, 200) || "file";
    const destination = `${folder}/${safeName}`;
    let result;
    try {
      result = await fetchJson(
        `${DROPBOX_CONTENT_API}/files/upload`,
        {
          method: "POST",
          headers: {
            Authorization: `Bearer ${accessToken}`,
            "Content-Type": "application/octet-stream",
            "Dropbox-API-Arg": dropboxArgHeader({
              path: destination,
              mode: "add",
              autorename: true,
              mute: true,
            }),
          },
          body: upload.buffer,
        },
        120_000
      );
    } catch (error) {
      throw upstreamError("Dropbox", error);
    }
    if (!result.response.ok) throw dropboxApiError(result.response, result.data);
    sendJson(res, 200, {
      success: true,
      file: {
        id: result.data.id,
        name: result.data.name,
        path: result.data.path_display,
        size: result.data.size,
      },
    });
  } finally {
    releaseVideoSlot();
  }
}, { auth: true });

// ============================================================
// INSTAGRAM ROUTES (Unified Login / Facebook Login for Business)
// ============================================================
const threadsUpgradeAttempts = new Map();

async function getThreadsAccount(userId, { refresh = true } = {}) {
  let account = await selectTokenRow("threads_accounts", userId);
  if (!account?.access_token) return null;
  const expiresAt = new Date(account.access_expires_at || 0).getTime();
  if (!Number.isFinite(expiresAt) || expiresAt <= Date.now() + 60_000) {
    throw reconnectError("Threads", "THREADS_TOKEN_EXPIRED");
  }
  // Jeton court gardé faute de mieux à la connexion : on retente l'échange
  // longue durée (au plus une fois toutes les 5 minutes).
  const issuedAtMs = new Date(account.access_issued_at || 0).getTime();
  const isShortLived = Number.isFinite(issuedAtMs) && expiresAt - issuedAtMs <= 2 * 3600 * 1000;
  if (refresh && isShortLived) {
    const lastTry = threadsUpgradeAttempts.get(userId) || 0;
    if (Date.now() - lastTry > 5 * 60 * 1000) {
      threadsUpgradeAttempts.set(userId, Date.now());
      const upgraded = await withLock("threads-token-upgrade:" + userId, async () => {
        const long = await exchangeThreadsLongLivedToken(account.access_token);
        if (!long.token) return null;
        const now = new Date().toISOString();
        const row = {
          access_token: encryptSecret(long.token),
          access_expires_at: iso(Date.now() + long.expiresIn * 1000),
          access_issued_at: now, access_refreshed_at: now, last_error: null, updated_at: now,
        };
        const { error } = await supabaseAdmin.from("threads_accounts").update(row).eq("workspace_id", await workspaceIdForUser(userId));
        if (error) throw dbError("threads_accounts upgrade", error);
        return { ...account, ...row, access_token: long.token };
      });
      if (upgraded) return upgraded;
    }
    return account;
  }
  if (!refresh || expiresAt > Date.now() + 7 * 86400000) return account;
  const issuedAt = new Date(account.access_issued_at || expiresAt - 60 * 86400000).getTime();
  if (!Number.isFinite(issuedAt) || Date.now() - issuedAt < 86400000) return account;

  return withLock("threads-token-refresh:" + userId, async () => {
    const latest = await selectTokenRow("threads_accounts", userId);
    if (!latest?.access_token) return null;
    const expiry = new Date(latest.access_expires_at || 0).getTime();
    if (expiry > Date.now() + 7 * 86400000) return latest;
    if (expiry <= Date.now() + 60000) throw reconnectError("Threads", "THREADS_TOKEN_EXPIRED");
    const issued = new Date(latest.access_issued_at || expiry - 60 * 86400000).getTime();
    if (Date.now() - issued < 86400000) return latest;

    const refreshUrl = new URL(THREADS_API + "/refresh_access_token");
    refreshUrl.search = new URLSearchParams({
      grant_type: "th_refresh_token",
      access_token: latest.access_token,
    }).toString();
    const result = await fetchJson(refreshUrl.toString(), {}, 20000);
    if (!result.response.ok || !result.data?.access_token || !Number(result.data?.expires_in)) {
      const message = result.data?.error?.message || result.data?.error_message || "Threads token refresh failed";
      await supabaseAdmin.from("threads_accounts").update({ last_error: String(message).slice(0, 500) }).eq("workspace_id", await workspaceIdForUser(userId));
      if (expiry <= Date.now() + 86400000) throw reconnectError("Threads", "THREADS_TOKEN_REFRESH_FAILED");
      console.warn("[threads:refresh]", message);
      return latest;
    }
    const now = new Date().toISOString();
    const row = {
      access_token: encryptSecret(result.data.access_token),
      access_expires_at: iso(Date.now() + Number(result.data.expires_in) * 1000),
      access_issued_at: now,
      access_refreshed_at: now,
      last_error: null,
      updated_at: now,
    };
    const { error } = await supabaseAdmin.from("threads_accounts").update(row).eq("workspace_id", await workspaceIdForUser(userId));
    if (error) throw dbError("threads_accounts refresh", error);
    return { ...latest, ...row, access_token: result.data.access_token };
  });
}

async function threadsApiRequest(path, { method = "GET", params = {}, token } = {}) {
  const url = new URL(THREADS_GRAPH_API + path);
  if (method === "GET" || method === "DELETE") {
    const query = new URLSearchParams({ ...Object.fromEntries(Object.entries(params).map(([k,v]) => [k, String(v)])), access_token: token });
    url.search = query.toString();
    const result = await fetchJson(url.toString(), method === "DELETE" ? { method: "DELETE" } : {}, 30000);
    if (!result.response.ok || result.data?.error) {
      throw new HttpError(upstreamStatus(result.response.status), threadsErrorMessage(result.data, "Threads API request failed"), "THREADS_API_ERROR");
    }
    return result.data;
  }
  const body = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null) body.set(key, Array.isArray(value) ? value.join(",") : String(value));
  }
  body.set("access_token", token);
  const result = await fetchJson(url.toString(), {
    method,
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body,
  }, 45000);
  if (!result.response.ok || result.data?.error) {
    throw new HttpError(upstreamStatus(result.response.status), threadsErrorMessage(result.data, "Threads API request failed"), "THREADS_API_ERROR");
  }
  return result.data;
}

async function waitForThreadsContainer(id, token, intervalMs = 4000) {
  const deadline = Date.now() + 120000;
  while (Date.now() < deadline) {
    const result = await threadsApiRequest("/" + encodeURIComponent(id), { token, params: { fields: "status,error_message" } });
    const status = String(result.status || "").toUpperCase();
    if (status === "FINISHED" || status === "PUBLISHED") return;
    if (status === "ERROR" || status === "EXPIRED") {
      throw new HttpError(502, result.error_message || "Threads media processing failed", "THREADS_MEDIA_PROCESSING_FAILED");
    }
    await new Promise(resolve => setTimeout(resolve, intervalMs));
  }
  throw new HttpError(504, "Threads media processing timed out", "THREADS_MEDIA_TIMEOUT");
}

async function createThreadsContainer(account, text, item, token, carouselItem = false) {
  const params = { media_type: item ? (item.kind === "video" ? "VIDEO" : "IMAGE") : "TEXT", text: text || undefined };
  if (item) {
    const parsed = new URL(item.url);
    if (parsed.protocol !== "https:") throw new HttpError(400, "Threads media URLs must use HTTPS.", "THREADS_MEDIA_URL_INVALID");
    const ext = parsed.pathname.toLowerCase().split(".").pop();
    if (item.kind === "video") {
      if (!["mp4", "mov"].includes(ext)) throw new HttpError(400, "Threads videos must be MP4 or MOV.", "THREADS_VIDEO_FORMAT");
      params.video_url = item.url;
    } else {
      if (!["jpg", "jpeg", "png"].includes(ext)) throw new HttpError(400, "Threads images must be JPEG or PNG.", "THREADS_IMAGE_FORMAT");
      params.image_url = item.url;
    }
  }
  if (carouselItem) params.is_carousel_item = true;
  const result = await threadsApiRequest("/" + encodeURIComponent(account.account_id) + "/threads", { method: "POST", token, params });
  if (!result?.id) throw new HttpError(502, "Threads did not return a media container", "THREADS_CONTAINER_FAILED");
  // Meta conseille d'attendre que le conteneur soit traité avant de publier :
  // vrai pour les vidéos, mais aussi pour les images (sinon « Media not ready »).
  if (item) await waitForThreadsContainer(result.id, token, item.kind === "video" ? 4000 : 1500);
  return String(result.id);
}

// Règles de publication Threads (texte ≤ 500 caractères, 5 liens max,
// 20 médias max, images JPEG/PNG ≤ 8 Mo, vidéos MP4/MOV ≤ 1 Go).
const THREADS_IMAGE_TYPES = new Set(["image/jpeg", "image/jpg", "image/pjpeg", "image/png"]);
const THREADS_VIDEO_TYPES = new Set(["video/mp4", "video/quicktime"]);
const THREADS_MAX_IMAGE_BYTES = 8 * 1024 * 1024;
const THREADS_MAX_VIDEO_BYTES = 1024 * 1024 * 1024;

function validateThreadsPostInput(text, media) {
  if (Array.from(text).length > 500) throw new HttpError(400, "Threads posts are limited to 500 characters.", "THREADS_TEXT_TOO_LONG");
  const links = text.match(/https?:\/\/\S+/gi) || [];
  if (links.length > 5) throw new HttpError(400, "Threads posts can contain at most 5 links.", "THREADS_TOO_MANY_LINKS");
  if (!text.trim() && media.length === 0) throw new HttpError(400, "Threads posts need text or at least one image or video.", "THREADS_EMPTY_POST");
  if (media.length > 20) throw new HttpError(400, "Threads supports up to 20 carousel items.", "THREADS_MEDIA_LIMIT");
  for (const item of media) {
    if (item.mimeType && !THREADS_IMAGE_TYPES.has(item.mimeType) && !THREADS_VIDEO_TYPES.has(item.mimeType)) {
      throw new HttpError(400, "Threads only accepts JPEG or PNG images and MP4 or MOV videos.", "THREADS_MEDIA_FORMAT");
    }
    if (item.mimeType && THREADS_IMAGE_TYPES.has(item.mimeType) && item.size > THREADS_MAX_IMAGE_BYTES) {
      throw new HttpError(400, "Threads images must be 8 MB or smaller.", "THREADS_IMAGE_TOO_LARGE");
    }
    if (item.mimeType && THREADS_VIDEO_TYPES.has(item.mimeType) && item.size > THREADS_MAX_VIDEO_BYTES) {
      throw new HttpError(400, "Threads videos must be 1 GB or smaller.", "THREADS_VIDEO_TOO_LARGE");
    }
  }
}

async function publishThreadsPost(post) {
  const text = String(post.content || "");
  const media = Array.isArray(post.media) ? post.media.filter(item => item?.url) : [];
  validateThreadsPostInput(text, media.map(() => ({ mimeType: "", size: 0 })));
  const account = await getThreadsAccount(post.user_id);
  if (!account?.account_id) throw reconnectError("Threads", "THREADS_ACCOUNT_MISSING");
  let creationId;
  if (media.length <= 1) {
    creationId = await createThreadsContainer(account, text, media[0] || null, account.access_token);
  } else {
    const children = [];
    for (const item of media) children.push(await createThreadsContainer(account, "", item, account.access_token, true));
    const carousel = await threadsApiRequest("/" + encodeURIComponent(account.account_id) + "/threads", {
      method: "POST", token: account.access_token,
      params: { media_type: "CAROUSEL", children, text: text || undefined },
    });
    if (!carousel?.id) throw new HttpError(502, "Threads did not return a carousel container", "THREADS_CAROUSEL_FAILED");
    creationId = String(carousel.id);
    await waitForThreadsContainer(creationId, account.access_token);
  }
  const published = await threadsApiRequest("/" + encodeURIComponent(account.account_id) + "/threads_publish", {
    method: "POST", token: account.access_token, params: { creation_id: creationId },
  });
  if (!published?.id) throw new HttpError(502, "Threads did not confirm publication", "THREADS_PUBLISH_FAILED");
  return String(published.id);
}

async function publishThreadsScheduledPost(post) {
  if (["pending", "changes_requested"].includes(post.approval_status)) return null;
  return withLock("threads-post:" + post.id, async () => {
    const { data: claimed, error: claimError } = await supabaseAdmin.from("scheduled_posts")
      .update({ status: "publishing", last_error: null })
      .eq("id", post.id).eq("status", "external").select("*").maybeSingle();
    if (claimError) throw dbError("scheduled_posts claim Threads", claimError);
    if (!claimed) return null;
    try {
      const externalId = await publishThreadsPost(claimed);
      const { error } = await supabaseAdmin.from("scheduled_posts").update({
        status: "published", external_id: externalId, published_at: new Date().toISOString(), last_error: null,
      }).eq("id", claimed.id);
      if (error) throw dbError("scheduled_posts mark Threads published", error);
      return externalId;
    } catch (error) {
      await supabaseAdmin.from("scheduled_posts").update({
        status: "failed", last_error: String(error?.message || "Threads publication failed").slice(0, 1000),
      }).eq("id", claimed.id);
      throw error;
    }
  });
}

route("POST", "/api/threads/auth/url", async ({ res, user }) => {
  await assertChannelConnectionAllowed(user, "threads");
  if (!threadsEnabled) throw new HttpError(503, "Threads OAuth is not configured", "THREADS_NOT_CONFIGURED");
  if (threadsConfigWarnings.length) throw new HttpError(503, threadsConfigWarnings.join(" "), "THREADS_MISCONFIGURED");
  if (!TOKEN_ENCRYPTION_KEY) throw new HttpError(503, "TOKEN_ENCRYPTION_KEY must be configured before connecting Threads.", "THREADS_ENCRYPTION_NOT_CONFIGURED");
  const params = new URLSearchParams({
    client_id: THREADS_APP_ID, redirect_uri: THREADS_REDIRECT_URI,
    scope: THREADS_SCOPES, response_type: "code", state: createOAuthState("threads", user.id),
  });
  sendJson(res, 200, { success: true, url: "https://www.threads.net/oauth/authorize?" + params.toString() });
}, { auth: true });

route("GET", "/auth/threads/callback", async ({ res, url }) => {
  const frontBase = APP_URL + "/settings?section=channels";
  const redirectError = message => redirectTo(res, frontBase + "&threads_error=" + encodeURIComponent(String(message || "threads_callback_failed").slice(0, 500)));
  const oauthError = url.searchParams.get("error_description") || url.searchParams.get("error_message") || url.searchParams.get("error");
  if (oauthError) {
    console.error("[threads:callback] authorization error", url.searchParams.toString().slice(0, 500));
    return redirectError("Autorisation Threads refusée : " + oauthError + threadsHint(oauthError));
  }
  const code = url.searchParams.get("code");
  if (!code || code.length > 2048) return redirectError("missing_code");
  const stateInfo = extractOAuthState("threads", url.searchParams.get("state"));
  if (stateInfo.error) return redirectError("invalid_state_" + stateInfo.error);
  const userId = stateInfo.userId;
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(userId || "")) return redirectError("invalid_user");
  try {
    await dedupeCallback("threads:" + userId + ":" + sha256(code), async () => {
      const tokenResponse = await fetchJson(THREADS_API + "/oauth/access_token", {
        method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          client_id: THREADS_APP_ID, client_secret: THREADS_APP_SECRET,
          grant_type: "authorization_code", redirect_uri: THREADS_REDIRECT_URI, code,
        }),
      }, 20000);
      if (!tokenResponse.response.ok || !tokenResponse.data?.access_token) {
        console.error("[threads:callback] token exchange failed", tokenResponse.response.status, JSON.stringify(tokenResponse.data || {}).slice(0, 1000));
        const reason = threadsErrorMessage(tokenResponse.data, "Threads token exchange failed");
        const hint = threadsConfigWarnings.length ? " " + threadsConfigWarnings.join(" ") : threadsHint(reason);
        throw new HttpError(400, "Échange du code Threads refusé : " + reason + hint, "THREADS_TOKEN_EXCHANGE_FAILED");
      }
      // Si Meta refuse le jeton longue durée, on garde le jeton court (1 h) :
      // la connexion fonctionne tout de suite et getThreadsAccount retente
      // l'échange à chaque utilisation tant que le jeton court est valide.
      const shortToken = tokenResponse.data.access_token;
      const long = await exchangeThreadsLongLivedToken(shortToken);
      const token = long.token || shortToken;
      const expiresIn = long.token ? long.expiresIn : (Number(tokenResponse.data.expires_in) || THREADS_SHORT_TOKEN_TTL_S);
      const longError = long.token ? null : "Jeton Threads longue durée refusé : " + long.error;
      if (longError) console.warn("[threads:callback]", longError);
      let profile;
      try {
        profile = await threadsApiRequest("/me", { token, params: { fields: "id,username,threads_profile_picture_url" } });
      } catch (error) {
        const reason = longError ? longError + " — puis profil illisible : " + (error?.message || "erreur inconnue") : "Lecture du profil Threads impossible : " + (error?.message || "erreur inconnue");
        throw new HttpError(502, reason + threadsHint(reason), "THREADS_PROFILE_FAILED");
      }
      if (!profile?.id) throw new HttpError(502, "Unable to read Threads profile", "THREADS_PROFILE_FAILED");
      const now = new Date().toISOString();
      const { error } = await supabaseAdmin.from("threads_accounts").upsert({
        user_id: userId, workspace_id: await workspaceIdForUser(userId), access_token: encryptSecret(token),
        access_expires_at: iso(Date.now() + expiresIn * 1000),
        access_issued_at: now, access_refreshed_at: null, last_error: longError ? longError.slice(0, 500) : null,
        account_id: String(profile.id), display_name: profile.username || null,
        avatar_url: profile.threads_profile_picture_url || null, updated_at: now,
      }, { onConflict: "workspace_id" });
      if (error) throw dbError("threads_accounts upsert", error);
    });
    redirectTo(res, frontBase + "&threads=1");
  } catch (error) {
    console.error("[threads:callback]", error?.message || error);
    // Le même callback peut arriver deux fois (une autre instance, un retry du
    // proxy, un rechargement). Le second passage reçoit alors
    // « used_authorization_code » alors que le premier a peut-être réussi :
    // si le compte vient d'être enregistré, la connexion est bonne.
    if (error?.code === "THREADS_TOKEN_EXCHANGE_FAILED" && /used_authorization_code|4279030/.test(String(error.message))) {
      try {
        const { data: row } = await supabaseAdmin.from("threads_accounts")
          .select("updated_at, account_id").eq("workspace_id", await workspaceIdForUser(userId)).maybeSingle();
        const updatedAt = new Date(row?.updated_at || 0).getTime();
        if (row?.account_id && Date.now() - updatedAt < 10 * 60 * 1000) {
          return redirectTo(res, frontBase + "&threads=1");
        }
      } catch (lookupError) {
        console.warn("[threads:callback] account lookup failed:", lookupError?.message || lookupError);
      }
      return redirectError("Ce lien de connexion Threads a déjà été utilisé. Relance la connexion depuis la page Channels.");
    }
    redirectError(error?.message || "threads_callback_failed");
  }
});

route("GET", "/api/threads/status", async ({ res, user }) => {
  try {
    const account = await getThreadsAccount(user.id);
    let connected = Boolean(account?.access_token && account?.account_id);
    if (connected) {
      try {
        const profile = await threadsApiRequest("/me", {
          token: account.access_token,
          params: { fields: "id" },
        });
        connected = String(profile?.id || "") === String(account.account_id);
      } catch (error) {
        // Panne passagère ou limite de requêtes chez Threads : on ne déclare pas
        // le compte déconnecté pour autant (sinon il « clignote » dans l'UI).
        if (!(error?.code === "THREADS_API_ERROR" && (error.status === 429 || error.status >= 500)) && error?.code !== "UPSTREAM_TIMEOUT") throw error;
        console.warn("[threads:status] transient check failure:", error?.message || error);
      }
    }
    sendJson(res, 200, {
      success: true, connected, expires_at: connected ? account.access_expires_at : null,
      warning: connected && account.last_error ? String(account.last_error) : null,
      reconnect_required: !connected && Boolean(account),
      account: connected ? { display_name: account.display_name || null, avatar_url: account.avatar_url || null, account_id: account.account_id || null } : null,
    });
  } catch (error) {
    if (error?.code === "THREADS_TOKEN_EXPIRED" || error?.code === "THREADS_TOKEN_REFRESH_FAILED" ||
        (error?.code === "THREADS_API_ERROR" && (error.status === 400 || error.status === 401))) {
      sendJson(res, 200, { success: true, connected: false, reconnect_required: true, account: null });
      return;
    }
    throw error;
  }
}, { auth: true });

route("DELETE", "/api/threads/disconnect", async ({ res, user }) => {
  // Threads Login does not document a token-revocation endpoint in its API
  // collection. Remove the local encrypted credential; the user can also
  // revoke the app from Threads account permissions.
  const { error } = await supabaseAdmin.from("threads_accounts").delete().eq("workspace_id", user.workspace_id);
  if (error) throw dbError("threads_accounts.delete", error);
  sendJson(res, 200, { success: true, revoked: false });
}, { auth: true });

route(
  "POST",
  "/api/instagram/login",
  async ({ res, user }) => {
    await assertChannelConnectionAllowed(user, "instagram");
    // Priorité au parcours Unified Login / Facebook Login for Business configuré dans Meta.
    // Les permissions sont définies dans META_IG_CONFIG_ID : ne pas ajouter scope ici.
    // Le state reste signé et lié à l'utilisateur Stone.
    if (instagramUnifiedLoginEnabled) {
      const params = new URLSearchParams({
        client_id: META_APP_ID,
        config_id: META_IG_CONFIG_ID,
        display: "popup",
        override_default_response_type: "true",
        redirect_uri: INSTAGRAM_REDIRECT_URI,
        response_type: "code",
        state: createOAuthState("instagram", user.id),
        prompt: "login",
      });
      sendJson(res, 200, {
        success: true,
        url: `https://www.facebook.com/dialog/oauth?${params.toString()}`,
      });
      return;
    }

    // Repli sur Instagram Login direct uniquement si le parcours Meta
    // Facebook Login for Business n'est pas configuré.
    const params = new URLSearchParams({
      client_id: INSTAGRAM_APP_ID,
      redirect_uri: INSTAGRAM_REDIRECT_URI,
      response_type: "code",
      scope: "instagram_business_basic,instagram_business_content_publish",
      state: createOAuthState("instagram", user.id),
    });
    sendJson(res, 200, {
      success: true,
      url: `${INSTAGRAM_DIRECT_AUTHORIZE_URL}?${params.toString()}`,
    });
  },
  { auth: true }
);

// Callback navigateur : PAS d'auth (Facebook redirige le navigateur).
// → le userId est porté par le state signé, vérifié par extractOAuthState.
route("GET", "/api/instagram/callback", async ({ res, url }) => {
  const frontBase = `${APP_URL}/settings?section=channels`;
  const redirectError = (msg) => {
    const safe = String(msg || "instagram_callback_failed").slice(0, 300);
    redirectTo(res, `${frontBase}&instagram_error=${encodeURIComponent(safe)}`);
  };

  const errorCode = url.searchParams.get("error");
  const errorDescription =
    url.searchParams.get("error_description") || errorCode;
  if (errorDescription) {
    console.warn(`[instagram:callback] rejeté : ${errorDescription}`);
    redirectError(errorDescription);
    return;
  }
  const code = url.searchParams.get("code");
  if (!code || code.length > 2048) {
    redirectError("missing_code");
    return;
  }
  const stateInfo = extractOAuthState(
    "instagram",
    url.searchParams.get("state")
  );
  if (stateInfo.error) {
    console.warn(`[instagram:callback] state invalide (${stateInfo.error})`);
    redirectError(`invalid_state_${stateInfo.error}`);
    return;
  }
  const userId = stateInfo.userId;
  if (
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(
      userId
    )
  ) {
    redirectError("invalid_user");
    return;
  }
  try {
    const result = await dedupeCallback(
      `instagram:${userId}:${sha256(code)}`,
      async () => {
        if (!instagramUnifiedLoginEnabled && instagramDirectEnabled) {
          // Instagram Login direct : échange du code contre un token court,
          // puis échange contre un token longue durée (environ 60 jours).
          const form = new URLSearchParams({
            client_id: INSTAGRAM_APP_ID,
            client_secret: INSTAGRAM_APP_SECRET,
            grant_type: "authorization_code",
            redirect_uri: INSTAGRAM_REDIRECT_URI,
            code,
          });
          const shortResult = await fetchJson(
            INSTAGRAM_DIRECT_TOKEN_URL,
            {
              method: "POST",
              headers: { "Content-Type": "application/x-www-form-urlencoded" },
              body: form,
            },
            20_000
          );
          if (!shortResult.response.ok || !shortResult.data?.access_token) {
            throw new HttpError(
              400,
              shortResult.data?.error_message || shortResult.data?.error?.message || "Instagram token exchange failed",
              "INSTAGRAM_TOKEN_EXCHANGE_FAILED"
            );
          }
          const longUrl = new URL(`${INSTAGRAM_DIRECT_GRAPH_API}/access_token`);
          longUrl.search = new URLSearchParams({
            grant_type: "ig_exchange",
            client_secret: INSTAGRAM_APP_SECRET,
            access_token: shortResult.data.access_token,
          }).toString();
          const longResult = await fetchJson(longUrl.toString(), {}, 20_000);
          if (!longResult.response.ok || !longResult.data?.access_token) {
            throw new HttpError(
              502,
              longResult.data?.error?.message || "Instagram long-lived token exchange failed",
              "INSTAGRAM_LONG_TOKEN_EXCHANGE_FAILED"
            );
          }
          const token = longResult.data.access_token;
          const fetchDirectInstagramProfile = async (fields) => {
            const profileUrl = new URL(`${INSTAGRAM_DIRECT_GRAPH_API}/me`);
            profileUrl.search = new URLSearchParams({
              fields,
              access_token: token,
            }).toString();
            return fetchJson(profileUrl.toString(), {}, 20_000);
          };

          // Demander la photo quand l'API Instagram Login la fournit.
          // Certaines configurations Meta ne l'exposent pas : dans ce cas,
          // refaire la lecture avec les champs de base pour ne pas bloquer
          // l'enregistrement du compte.
          let profileResult = await fetchDirectInstagramProfile(
            "user_id,username,account_type,profile_picture_url"
          );
          if (!profileResult.response.ok || !profileResult.data?.username) {
            const basicProfileResult = await fetchDirectInstagramProfile(
              "user_id,username,account_type"
            );
            if (!basicProfileResult.response.ok || !basicProfileResult.data?.username) {
              throw new HttpError(
                502,
                basicProfileResult.data?.error?.message ||
                  profileResult.data?.error?.message ||
                  "Unable to read Instagram profile",
                "INSTAGRAM_ACCOUNT_FETCH_FAILED"
              );
            }
            profileResult = basicProfileResult;
          }

          const profile = profileResult.data;
          await saveInstagramTokens(userId, {
            access_token: token,
            expires_in: longResult.data.expires_in || 5184000,
          }, {
            account_id: String(profile.user_id || shortResult.data.user_id),
            display_name: profile.username || profile.name || null,
            avatar_url: profile.profile_picture_url || null,
            auth_type: "instagram_login",
          });
          return { igId: profile.user_id || shortResult.data.user_id };
        }

        // Unified Login / Facebook Login for Business avec System User Access Token.
        const tok = await instagramGraphRequest("/oauth/access_token", {
          client_id: META_APP_ID,
          client_secret: META_APP_SECRET,
          redirect_uri: INSTAGRAM_REDIRECT_URI,
          code,
        });
        if (!tok?.access_token) {
          throw new HttpError(
            400,
            tok?.error?.message || "Token exchange failed",
            "INSTAGRAM_TOKEN_EXCHANGE_FAILED"
          );
        }
        // 2. Valider le jeton et récupérer les assets autorisés par la
        // configuration Unified Login (System User Access Token).
        const dbg = await instagramGraphRequest("/debug_token", {
          input_token: tok.access_token,
          access_token: `${META_APP_ID}|${META_APP_SECRET}`,
        });
        if (dbg?.data?.is_valid === false) {
          throw new HttpError(
            401,
            "Le jeton Meta retourné par Unified Login n'est pas valide. Vérifie la configuration et régénère le jeton.",
            "INSTAGRAM_INVALID_TOKEN"
          );
        }
        if (
          dbg?.data?.app_id &&
          String(dbg.data.app_id) !== String(META_APP_ID)
        ) {
          throw new HttpError(
            401,
            "Le jeton Instagram a été émis pour une autre application Meta que celle configurée dans Stone.",
            "INSTAGRAM_TOKEN_APP_MISMATCH"
          );
        }

        const granularScopes = Array.isArray(dbg?.data?.granular_scopes)
          ? dbg.data.granular_scopes
          : [];
        const instagramPermissionNames = new Set([
          "instagram_basic",
          "instagram_content_publish",
          "instagram_manage_comments",
          "instagram_manage_messages",
          "instagram_manage_insights",
        ]);
        const grantedScopes = new Set([
          ...(Array.isArray(dbg?.data?.scopes) ? dbg.data.scopes : []),
          ...granularScopes.map((scope) => scope?.scope).filter(Boolean),
        ]);
        const missingFeatureScopes = [...instagramPermissionNames].filter(
          (scope) => !grantedScopes.has(scope)
        );
        if (missingFeatureScopes.length) {
          console.warn(
            "[instagram:callback] permissions non accordées par la configuration Unified Login:",
            missingFeatureScopes.join(", ")
          );
        }

        // Avec une configuration SUAT, les identifiants des comptes Instagram
        // autorisés sont normalement exposés dans granular_scopes.target_ids.
        // On accepte aussi les autres permissions Instagram comme source
        // d'assets, car Meta peut renvoyer des granular scopes partiels.
        const candidateIds = [];
        for (const scope of granularScopes) {
          if (!instagramPermissionNames.has(scope?.scope)) continue;
          for (const targetId of scope?.target_ids || []) {
            const id = String(targetId || "").trim();
            if (id && !candidateIds.includes(id)) candidateIds.push(id);
          }
        }

        // Repli pour les configurations qui exposent les Pages associées
        // plutôt que l'IG User directement dans les granular scopes.
        try {
          const pages = await instagramGraphRequest("/me/accounts", {
            fields: "id,name,instagram_business_account",
            access_token: tok.access_token,
          });
          for (const page of pages?.data || []) {
            const id = page?.instagram_business_account?.id;
            if (id) {
              const normalizedId = String(id);
              if (!candidateIds.includes(normalizedId)) {
                candidateIds.push(normalizedId);
              }
            }
          }
        } catch (error) {
          // Le repli Pages peut être indisponible avec certaines configurations
          // SUAT qui attribuent directement l'asset Instagram.
          console.warn(
            "[instagram:callback] découverte via Pages indisponible:",
            error?.message || error
          );
        }

        if (!candidateIds.length) {
          throw new HttpError(
            400,
            "Meta n'a associé aucun compte Instagram à ce jeton. Dans la configuration Unified Login, sélectionne le compte Instagram comme asset et accorde instagram_basic.",
            "INSTAGRAM_NO_ACCOUNT"
          );
        }

        // 3. Lire le profil réel de chaque asset autorisé. Ne pas enregistrer
        // un simple ID de permission : on exige une réponse profil exploitable.
        let instagramProfile = null;
        let selectedInstagramId = null;
        let lastProfileError = null;
        for (const igId of candidateIds) {
          try {
            const profile = await instagramGraphRequest(
              `/${encodeURIComponent(igId)}`,
              {
                fields: "id,username,name,profile_picture_url",
                access_token: tok.access_token,
              }
            );
            if (profile?.id && (profile.username || profile.name)) {
              instagramProfile = profile;
              selectedInstagramId = String(profile.id);
              break;
            }
          } catch (error) {
            lastProfileError = error;
          }
        }

        if (!instagramProfile || !selectedInstagramId) {
          throw new HttpError(
            502,
            lastProfileError?.message ||
              "Meta a retourné un compte autorisé, mais son profil Instagram est inaccessible. Vérifie les assets et les permissions de la configuration Unified Login.",
            "INSTAGRAM_ACCOUNT_FETCH_FAILED"
          );
        }

        await saveInstagramTokens(
          userId,
          tok,
          {
            account_id: selectedInstagramId,
            display_name:
              instagramProfile.username || instagramProfile.name || null,
            avatar_url: instagramProfile.profile_picture_url || null,
            auth_type: "facebook_login_business_system_user",
            scope: [...grantedScopes].sort().join(" ") || null,
            token_type: dbg?.data?.type
              ? String(dbg.data.type).toUpperCase()
              : null,
          }
        );
        return { igId: selectedInstagramId };
      }
    );
    console.log(`[instagram:callback] compte ${result.igId} lié`);
    redirectTo(res, `${frontBase}&instagram=1`);
  } catch (error) {
    console.error("[instagram:callback]", error?.message || error);
    redirectError(error?.message || "instagram_callback_failed");
  }
});

route(
  "GET",
  "/api/instagram/status",
  async ({ res, user }) => {
    const account = await getInstagramAccount(user.id);
    const connected = Boolean(account?.access_token);
    sendJson(res, 200, {
      success: true,
      connected,
      account: connected
        ? {
            display_name: account.display_name || null,
            avatar_url: account.avatar_url || null,
            account_id: account.account_id || null,
          }
        : null,
    });
  },
  { auth: true }
);

route(
  "DELETE",
  "/api/instagram/disconnect",
  async ({ res, user }) => {
    const account = await getInstagramAccount(user.id);
    if (account?.access_token) {
      try {
        await fetchJson(
          `${INSTAGRAM_GRAPH_API}/me/permissions?access_token=${encodeURIComponent(
            account.access_token
          )}`,
          { method: "DELETE" },
          10_000
        );
      } catch (revokeError) {
        console.warn(
          "[instagram] revoke error:",
          revokeError?.message || revokeError
        );
      }
    }
    const { error } = await supabaseAdmin
      .from("instagram_accounts")
      .delete()
      .eq("workspace_id", user.workspace_id);
    if (error) throw dbError("instagram_accounts.delete", error);
    sendJson(res, 200, { success: true });
  },
  { auth: true }
);

// ============================================================
// SOCIAL PROVIDERS — OAuth, secure account storage and publishing
// ============================================================
const SOCIAL_PROVIDER_LABELS = {
  facebook: "Facebook",
  linkedin: "LinkedIn",
  x: "X",
  bluesky: "Bluesky",
  mastodon: "Mastodon",
};

function socialRedirect(res, provider, error) {
  const base = APP_URL + "/settings?section=channels";
  const query = error
    ? "&" + provider + "_error=" + encodeURIComponent(String(error).slice(0, 500))
    : "&" + provider + "=1";
  redirectTo(res, base + query);
}

function socialHttpError(provider, result, fallback) {
  const data = result?.data || {};
  const message =
    data?.error?.message ||
    data?.message ||
    data?.error_description ||
    (typeof data?.error === "string" ? data.error : "") ||
    fallback ||
    (provider + " API request failed");
  return new HttpError(
    upstreamStatus(result?.response?.status || 502),
    SOCIAL_PROVIDER_LABELS[provider] + ": " + String(message).slice(0, 800),
    "SOCIAL_PROVIDER_API_ERROR"
  );
}

async function socialFetchJson(provider, url, options = {}, timeout = 30000) {
  let result;
  try {
    result = await fetchJson(url, options, timeout);
  } catch (error) {
    throw upstreamError(SOCIAL_PROVIDER_LABELS[provider], error);
  }
  if (!result.response.ok || result.data?.error || result.data?.errors) {
    throw socialHttpError(provider, result, "The provider rejected the request.");
  }
  return result.data;
}

async function saveSocialOAuthState(provider, state, userId, extras = {}) {
  const row = {
    state_hash: sha256(state),
    provider,
    user_id: userId,
    workspace_id: extras.workspace_id || await personalWorkspaceId(userId),
    verifier: extras.verifier ? encryptSecret(extras.verifier) : null,
    client_id: extras.client_id || null,
    client_secret: extras.client_secret ? encryptSecret(extras.client_secret) : null,
    instance_url: extras.instance_url || null,
    expires_at: iso(Date.now() + 10 * 60 * 1000),
  };
  const { error } = await supabaseAdmin.from("social_oauth_states").insert(row);
  if (error) throw dbError("social_oauth_states.insert", error);
}

async function consumeSocialOAuthState(provider, state) {
  const { data, error } = await supabaseAdmin
    .from("social_oauth_states")
    .delete()
    .eq("state_hash", sha256(state || ""))
    .select("*")
    .maybeSingle();
  if (error) throw dbError("social_oauth_states.consume", error);
  if (!data || data.provider !== provider) {
    throw new HttpError(400, "The social connection request is missing, expired or already used.", "SOCIAL_OAUTH_STATE_INVALID");
  }
  if (new Date(data.expires_at || 0).getTime() <= Date.now()) {
    throw new HttpError(400, "The social connection request has expired. Start again from Channels.", "SOCIAL_OAUTH_STATE_EXPIRED");
  }
  return {
    ...data,
    verifier: decryptSecret(data.verifier),
    client_secret: decryptSecret(data.client_secret),
  };
}

async function getSocialAccount(provider, userId, { refresh = true, workspaceId = null } = {}) {
  const resolvedWorkspaceId = workspaceId || await personalWorkspaceId(userId);
  const load = async () => {
    const { data, error } = await supabaseAdmin
      .from("social_accounts")
      .select("*")
      .eq("workspace_id", resolvedWorkspaceId)
      .eq("provider", provider)
      .maybeSingle();
    if (error) throw dbError("social_accounts.select", error);
    if (!data?.access_token) return null;
    return {
      ...data,
      access_token: decryptSecret(data.access_token),
      refresh_token: decryptSecret(data.refresh_token),
      client_secret: decryptSecret(data.client_secret),
    };
  };

  let account = await load();
  if (!account?.access_token) return null;

  const expiresAt = account.access_expires_at
    ? new Date(account.access_expires_at).getTime()
    : Infinity;
  if (!refresh || expiresAt > Date.now() + 120000) return account;

  return withLock("social-refresh:" + provider + ":" + resolvedWorkspaceId, async () => {
    // Reload inside the lock: another request may already have rotated the
    // refresh token while this request was waiting.
    account = await load();
    if (!account?.access_token) return null;

    const currentExpiry = account.access_expires_at
      ? new Date(account.access_expires_at).getTime()
      : Infinity;
    if (currentExpiry > Date.now() + 120000) return account;

    const refreshExpiry = account.refresh_expires_at
      ? new Date(account.refresh_expires_at).getTime()
      : Infinity;
    if (!account.refresh_token || refreshExpiry <= Date.now() + 120000) {
      throw reconnectError(SOCIAL_PROVIDER_LABELS[provider], "SOCIAL_TOKEN_EXPIRED");
    }

    const next = new URLSearchParams();
    let tokenUrl = "";
    const headers = { "Content-Type": "application/x-www-form-urlencoded" };

    if (provider === "linkedin") {
      if (!LINKEDIN_CLIENT_ID || !LINKEDIN_CLIENT_SECRET) {
        throw reconnectError("LinkedIn", "SOCIAL_TOKEN_REFRESH_FAILED");
      }
      tokenUrl = "https://www.linkedin.com/oauth/v2/accessToken";
      next.set("grant_type", "refresh_token");
      next.set("refresh_token", account.refresh_token);
      next.set("client_id", LINKEDIN_CLIENT_ID);
      next.set("client_secret", LINKEDIN_CLIENT_SECRET);
    } else if (provider === "x") {
      tokenUrl = "https://api.x.com/2/oauth2/token";
      next.set("grant_type", "refresh_token");
      next.set("refresh_token", account.refresh_token);
      next.set("client_id", X_CLIENT_ID);
      if (X_CLIENT_SECRET) {
        headers.Authorization = "Basic " + Buffer.from(X_CLIENT_ID + ":" + X_CLIENT_SECRET).toString("base64");
        next.delete("client_id");
      }
    } else if (provider === "bluesky") {
      const refreshed = await socialFetchJson(
        provider,
        (account.instance_url || BLUESKY_PDS_URL) + "/xrpc/com.atproto.server.refreshSession",
        { headers: { Authorization: "Bearer " + account.refresh_token } },
        20000
      );
      if (!refreshed?.accessJwt || !refreshed?.refreshJwt) {
        throw reconnectError("Bluesky", "SOCIAL_TOKEN_REFRESH_FAILED");
      }
      const now = new Date().toISOString();
      const payload = {
        access_token: encryptSecret(refreshed.accessJwt),
        refresh_token: encryptSecret(refreshed.refreshJwt),
        access_expires_at: iso(Date.now() + 90 * 60 * 1000),
        updated_at: now,
      };
      const { error: saveError } = await supabaseAdmin.from("social_accounts")
        .update(payload).eq("workspace_id", resolvedWorkspaceId).eq("provider", provider);
      if (saveError) throw dbError("social_accounts refresh Bluesky", saveError);
      return {
        ...account,
        ...payload,
        access_token: refreshed.accessJwt,
        refresh_token: refreshed.refreshJwt,
      };
    } else {
      // Providers without a refresh grant must go through OAuth again. Never
      // return an expired token as if it were usable.
      throw reconnectError(SOCIAL_PROVIDER_LABELS[provider], "SOCIAL_TOKEN_EXPIRED");
    }

    let refreshed;
    try {
      refreshed = await socialFetchJson(provider, tokenUrl, {
        method: "POST",
        headers,
        body: next,
      }, 20000);
    } catch (error) {
      const status = Number(error?.status || error?.upstreamStatus || 0);
      const detail = String(error?.code || "") + " " + String(error?.message || "");
      if (
        status === 400 ||
        status === 401 ||
        /invalid_grant|invalid_request|invalid.*refresh|refresh.*(invalid|expired|revoked)/i.test(detail)
      ) {
        throw reconnectError(SOCIAL_PROVIDER_LABELS[provider], "SOCIAL_TOKEN_REFRESH_FAILED");
      }
      throw error;
    }

    if (!refreshed?.access_token) {
      throw reconnectError(SOCIAL_PROVIDER_LABELS[provider], "SOCIAL_TOKEN_REFRESH_FAILED");
    }

    const nowMs = Date.now();
    const update = {
      access_token: encryptSecret(refreshed.access_token),
      access_expires_at: iso(nowMs + (Number(refreshed.expires_in) || 3600) * 1000),
      updated_at: new Date(nowMs).toISOString(),
    };
    if (refreshed.refresh_token) {
      update.refresh_token = encryptSecret(refreshed.refresh_token);
    }
    if (refreshed.refresh_token_expires_in !== undefined) {
      const refreshTtl = Number(refreshed.refresh_token_expires_in);
      update.refresh_expires_at = Number.isFinite(refreshTtl) && refreshTtl > 0
        ? iso(nowMs + refreshTtl * 1000)
        : null;
    }

    const { error: saveError } = await supabaseAdmin.from("social_accounts")
      .update(update).eq("workspace_id", resolvedWorkspaceId).eq("provider", provider);
    if (saveError) throw dbError("social_accounts refresh " + provider, saveError);

    return {
      ...account,
      ...update,
      access_token: refreshed.access_token,
      refresh_token: refreshed.refresh_token || account.refresh_token,
    };
  });
}
async function saveSocialAccount(provider, userId, values) {
  const now = new Date().toISOString();
  const row = {
    user_id: userId,
    workspace_id: values.workspace_id || await personalWorkspaceId(userId),
    provider,
    account_id: values.account_id || null,
    display_name: values.display_name || null,
    avatar_url: values.avatar_url || null,
    access_token: encryptSecret(values.access_token),
    refresh_token: values.refresh_token ? encryptSecret(values.refresh_token) : null,
    access_expires_at: values.expires_in ? iso(Date.now() + Number(values.expires_in) * 1000) : null,
    refresh_expires_at: values.refresh_expires_in ? iso(Date.now() + Number(values.refresh_expires_in) * 1000) : null,
    client_id: values.client_id || null,
    client_secret: values.client_secret ? encryptSecret(values.client_secret) : null,
    instance_url: values.instance_url || null,
    metadata: values.metadata || {},
    updated_at: now,
  };
  const { error } = await supabaseAdmin.from("social_accounts").upsert(row, { onConflict: "workspace_id,provider" });
  if (error) throw dbError("social_accounts upsert " + provider, error);
}

function normalizeMastodonInstance(value) {
  const raw = String(value || "").trim();
  if (!raw) throw new HttpError(400, "Enter your Mastodon server, for example mastodon.social.", "MASTODON_INSTANCE_REQUIRED");
  let url;
  try {
    url = new URL(raw.includes("://") ? raw : "https://" + raw);
  } catch {
    throw new HttpError(400, "The Mastodon server address is invalid.", "MASTODON_INSTANCE_INVALID");
  }
  const host = url.hostname.toLowerCase();
  const blocked = host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") ||
    host === "127.0.0.1" || host === "::1" || /^10\./.test(host) ||
    /^192\.168\./.test(host) || /^169\.254\./.test(host) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(host);
  if (url.protocol !== "https:" || blocked || !host.includes(".") || url.username || url.password || url.port || url.search || url.hash) {
    throw new HttpError(400, "Use a public Mastodon server address with HTTPS.", "MASTODON_INSTANCE_INVALID");
  }
  return url.origin;
}

function socialRequireNoMedia(post, provider) {
  if (Array.isArray(post.media) && post.media.length) {
    throw new HttpError(
      400,
      SOCIAL_PROVIDER_LABELS[provider] + " publishing through this Stone connector currently supports text-only posts. Remove the attached media or publish it to a media-supported channel.",
      "SOCIAL_TEXT_ONLY"
    );
  }
  const text = String(post.content || "").trim();
  if (!text) throw new HttpError(400, "Write some text before publishing to " + SOCIAL_PROVIDER_LABELS[provider] + ".", "SOCIAL_POST_EMPTY");
  return text;
}

async function publishSocialPost(post) {
  const provider = String(post.network || "");
  if (!SOCIAL_MANAGED_PROVIDERS.includes(provider)) {
    throw new HttpError(400, "Unsupported social provider.", "SOCIAL_PROVIDER_UNSUPPORTED");
  }
  const text = socialRequireNoMedia(post, provider);
  const account = await getSocialAccount(provider, post.user_id, { workspaceId: post.workspace_id });
  if (!account?.access_token) throw reconnectError(SOCIAL_PROVIDER_LABELS[provider], "SOCIAL_ACCOUNT_MISSING");
  let result;

  if (provider === "facebook") {
    const pageId = account.account_id;
    if (!pageId) throw reconnectError("Facebook Page", "FACEBOOK_PAGE_MISSING");
    const body = new URLSearchParams({ message: text, access_token: account.access_token });
    result = await socialFetchJson(provider, META_GRAPH_API + "/" + encodeURIComponent(pageId) + "/feed", {
      method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body,
    });
    return String(result.id || "");
  }

  if (provider === "linkedin") {
    if (text.length > 3000) throw new HttpError(400, "LinkedIn posts are limited to 3,000 characters.", "LINKEDIN_TEXT_TOO_LONG");
    const version = LINKEDIN_API_VERSION;
    result = await socialFetchJson(provider, "https://api.linkedin.com/rest/posts", {
      method: "POST",
      headers: {
        Authorization: "Bearer " + account.access_token,
        "Content-Type": "application/json",
        "LinkedIn-Version": version,
        "X-Restli-Protocol-Version": "2.0.0",
      },
      body: JSON.stringify({
        author: "urn:li:person:" + account.account_id,
        commentary: text,
        visibility: "PUBLIC",
        distribution: {
          feedDistribution: "MAIN_FEED",
          targetEntities: [],
          thirdPartyDistributionChannels: [],
        },
        lifecycleState: "PUBLISHED",
        isReshareDisabledByAuthor: false,
      }),
    });
    const postId = result.id || result.value || null;
    return postId ? String(postId).replace(/^urn:li:share:/, "") : "linkedin-post";
  }

  if (provider === "x") {
    if (text.length > 280) throw new HttpError(400, "X posts are limited to 280 characters on this connector.", "X_TEXT_TOO_LONG");
    result = await socialFetchJson(provider, "https://api.x.com/2/tweets", {
      method: "POST",
      headers: { Authorization: "Bearer " + account.access_token, "Content-Type": "application/json" },
      body: JSON.stringify({ text }),
    });
    return String(result.data?.id || "");
  }

  if (provider === "bluesky") {
    if (text.length > 300) throw new HttpError(400, "Bluesky posts are limited to 300 characters.", "BLUESKY_TEXT_TOO_LONG");
    const pds = account.instance_url || BLUESKY_PDS_URL;
    result = await socialFetchJson(provider, pds + "/xrpc/com.atproto.repo.createRecord", {
      method: "POST",
      headers: { Authorization: "Bearer " + account.access_token, "Content-Type": "application/json" },
      body: JSON.stringify({
        repo: account.account_id,
        collection: "app.bsky.feed.post",
        record: { "$type": "app.bsky.feed.post", text, createdAt: new Date().toISOString() },
      }),
    });
    return String(result.uri || "");
  }

  if (provider === "mastodon") {
    const base = account.instance_url;
    if (!base) throw reconnectError("Mastodon", "MASTODON_INSTANCE_MISSING");
    if (text.length > 500) throw new HttpError(400, "Mastodon text is limited to 500 characters on this connector.", "MASTODON_TEXT_TOO_LONG");
    const body = new URLSearchParams({ status: text, visibility: "public" });
    result = await socialFetchJson(provider, base + "/api/v1/statuses", {
      method: "POST",
      headers: { Authorization: "Bearer " + account.access_token, "Content-Type": "application/x-www-form-urlencoded" },
      body,
    });
    return String(result.id || "");
  }


  throw new HttpError(400, "Unsupported social provider.", "SOCIAL_PROVIDER_UNSUPPORTED");
}

async function publishSocialScheduledPost(post) {
  if (["pending", "changes_requested"].includes(post.approval_status)) return null;
  return withLock("social-post:" + post.id, async () => {
    const { data: claimed, error: claimError } = await supabaseAdmin.from("scheduled_posts")
      .update({ status: "publishing", last_error: null })
      .eq("id", post.id).eq("status", "external").select("*").maybeSingle();
    if (claimError) throw dbError("scheduled_posts claim " + post.network, claimError);
    if (!claimed) return null;
    try {
      const externalId = await publishSocialPost(claimed);
      const { error } = await supabaseAdmin.from("scheduled_posts").update({
        status: "published",
        external_id: externalId || null,
        published_at: new Date().toISOString(),
        last_error: null,
      }).eq("id", claimed.id);
      if (error) throw dbError("scheduled_posts mark " + post.network + " published", error);
      return externalId;
    } catch (error) {
      await supabaseAdmin.from("scheduled_posts").update({
        status: "failed",
        last_error: String(error?.message || "Social publication failed").slice(0, 1000),
      }).eq("id", claimed.id);
      throw error;
    }
  });
}

async function socialAccountStatus(provider, userId, workspaceId = null) {
  try {
    const account = await getSocialAccount(provider, userId, { workspaceId });
    if (!account?.access_token) return { success: true, connected: false, account: null };

    // Validate LinkedIn against the live member profile. Tokens can be revoked
    // before their recorded expiry; relying only on the timestamp leaves Stone
    // showing a stale "connected" badge until the next publication fails.
    if (provider === "linkedin") {
      let profile;
      try {
        profile = await socialFetchJson("linkedin", "https://api.linkedin.com/v2/userinfo", {
          headers: { Authorization: "Bearer " + account.access_token },
        }, 15000);
      } catch (profileError) {
        // LinkedIn 401/403 responses are normalized to 400 by upstreamStatus().
        // Other failures (timeouts, rate limits, 5xx) are transient and must not
        // erase a valid stored connection.
        if (
          [400, 401, 403].includes(Number(profileError?.status)) ||
          /invalid_token|token.*(expired|revoked)|unauthorized/i.test(String(profileError?.message || ""))
        ) {
          return { success: true, connected: false, reconnect_required: true, account: null };
        }
        throw profileError;
      }

      if (!profile?.sub || String(profile.sub) !== String(account.account_id)) {
        return { success: true, connected: false, reconnect_required: true, account: null };
      }

      const patch = {};
      if (profile.name && profile.name !== account.display_name) {
        patch.display_name = profile.name;
      }
      if (profile.picture && profile.picture !== account.avatar_url) {
        patch.avatar_url = profile.picture;
      }
      if (Object.keys(patch).length) {
        const { error: updateError } = await supabaseAdmin.from("social_accounts")
          .update(patch).eq("workspace_id", account.workspace_id).eq("provider", provider);
        if (updateError) throw dbError("social_accounts LinkedIn profile update", updateError);
        Object.assign(account, patch);
      }
    }

    // Bluesky profile pictures are not included in createSession; fetch the
    // public actor profile and persist its avatar for the Channels cache.
    if (provider === "bluesky" && !account.avatar_url && account.account_id) {
      try {
        const profileUrl = new URL((account.instance_url || BLUESKY_PDS_URL) + "/xrpc/app.bsky.actor.getProfile");
        profileUrl.searchParams.set("actor", account.account_id);
        const profile = await socialFetchJson(provider, profileUrl.toString(), {
          headers: { Authorization: "Bearer " + account.access_token },
        }, 15000);
        const avatarUrl = typeof profile.avatar === "string" ? profile.avatar : null;
        const displayName = profile.handle ? "@" + profile.handle : account.display_name;
        if (avatarUrl || displayName !== account.display_name) {
          const patch = {};
          if (avatarUrl) patch.avatar_url = avatarUrl;
          if (displayName) patch.display_name = displayName;
          const { error: updateError } = await supabaseAdmin.from("social_accounts")
            .update(patch).eq("workspace_id", account.workspace_id).eq("provider", provider);
          if (updateError) throw dbError("social_accounts Bluesky profile update", updateError);
          Object.assign(account, patch);
        }
      } catch (profileError) {
        console.warn("[bluesky] profile avatar lookup failed:", profileError?.message || profileError);
      }
    }

    return {
      success: true,
      connected: true,
      expires_at: account.access_expires_at || null,
      account: {
        display_name: account.display_name || null,
        avatar_url: account.avatar_url || null,
        account_id: account.account_id || null,
      },
    };
  } catch (error) {
    if (error?.code === "SOCIAL_TOKEN_EXPIRED" || error?.code === "SOCIAL_TOKEN_REFRESH_FAILED") {
      return { success: true, connected: false, reconnect_required: true, account: null };
    }
    throw error;
  }
}

async function beginSocialOAuth(provider, user, authorizeUrl, extras = {}) {
  await assertChannelConnectionAllowed(user, provider);
  if (!TOKEN_ENCRYPTION_KEY) {
    throw new HttpError(503, "TOKEN_ENCRYPTION_KEY must be configured on Render before connecting social accounts.", "TOKEN_ENCRYPTION_REQUIRED");
  }
  const state = createOAuthState(provider, user.id);
  await saveSocialOAuthState(provider, state, user.id, { ...extras, workspace_id: user.workspace_id || extras.workspace_id });
  authorizeUrl.searchParams.set("state", state);
  return authorizeUrl.toString();
}

function socialCallbackError(res, provider, error) {
  console.error("[" + provider + ":callback]", String(error?.message || error).slice(0, 1000));
  socialRedirect(res, provider, error?.message || String(error));
}

// LinkedIn publishes the same OIDC profile claims in UserInfo and, when
// available, the signed ID token. Verify the ID token before using its
// picture claim as a fallback for UserInfo responses without "picture".
let linkedinJwksCache = null;
let linkedinJwksExpiresAt = 0;

function decodeLinkedInJwtPart(part) {
  try {
    return JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
  } catch {
    throw new Error("LinkedIn returned a malformed ID token.");
  }
}

async function verifyLinkedInIdToken(idToken) {
  if (typeof idToken !== "string" || !idToken) return null;
  const parts = idToken.split(".");
  if (parts.length !== 3) throw new Error("LinkedIn returned a malformed ID token.");

  const header = decodeLinkedInJwtPart(parts[0]);
  const claims = decodeLinkedInJwtPart(parts[1]);
  if (header.alg !== "RS256" || typeof header.kid !== "string") {
    throw new Error("LinkedIn ID token uses an unsupported signing algorithm.");
  }

  let jwks = linkedinJwksCache;
  if (!jwks || Date.now() >= linkedinJwksExpiresAt) {
    const response = await fetch("https://www.linkedin.com/oauth/openid/jwks", {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(10000),
    });
    if (!response.ok) throw new Error("Unable to retrieve LinkedIn's signing keys.");
    jwks = await response.json();
    if (!Array.isArray(jwks?.keys)) throw new Error("LinkedIn's signing-key response is invalid.");
    linkedinJwksCache = jwks;
    linkedinJwksExpiresAt = Date.now() + 60 * 60 * 1000;
  }

  const jwk = jwks.keys.find((key) => key?.kid === header.kid && key?.kty === "RSA");
  if (!jwk) throw new Error("LinkedIn ID token signing key was not found.");
  const publicKey = crypto.createPublicKey({ key: jwk, format: "jwk" });
  const signedContent = Buffer.from(parts[0] + "." + parts[1]);
  const signature = Buffer.from(parts[2], "base64url");
  if (!crypto.verify("RSA-SHA256", signedContent, publicKey, signature)) {
    throw new Error("LinkedIn ID token signature is invalid.");
  }

  const nowSeconds = Math.floor(Date.now() / 1000);
  const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (
    claims.iss !== "https://www.linkedin.com" ||
    !audiences.includes(LINKEDIN_CLIENT_ID) ||
    !Number.isFinite(Number(claims.exp)) ||
    Number(claims.exp) <= nowSeconds ||
    !Number.isFinite(Number(claims.iat)) ||
    Number(claims.iat) > nowSeconds + 60 ||
    typeof claims.sub !== "string" ||
    (claims.azp && claims.azp !== LINKEDIN_CLIENT_ID)
  ) {
    throw new Error("LinkedIn ID token claims failed validation.");
  }
  return claims;
}

// Facebook Pages OAuth. Uses the Meta app credentials already created for Stone's Instagram integration.
route("POST", "/api/facebook/auth/url", async ({ res, user }) => {
  if (!FACEBOOK_ENABLED) throw new HttpError(503, "Set META_APP_ID, META_APP_SECRET and FACEBOOK_REDIRECT_URI on Render first.", "FACEBOOK_NOT_CONFIGURED");
  const url = new URL("https://www.facebook.com/" + (env("META_GRAPH_API_VERSION") || "v27.0") + "/dialog/oauth");
  url.search = new URLSearchParams({
    client_id: META_APP_ID,
    redirect_uri: FACEBOOK_REDIRECT_URI,
    response_type: "code",
    scope: "pages_show_list,pages_read_engagement,pages_manage_posts",
  }).toString();
  sendJson(res, 200, { success: true, url: await beginSocialOAuth("facebook", user, url) });
}, { auth: true });

route("GET", "/auth/facebook/callback", async ({ res, url }) => {
  try {
    if (url.searchParams.get("error")) throw new Error(url.searchParams.get("error_description") || url.searchParams.get("error"));
    const state = url.searchParams.get("state");
    const stateInfo = extractOAuthState("facebook", state);
    if (stateInfo.error) throw new Error("Facebook authorization state is invalid or expired.");
    const pending = await consumeSocialOAuthState("facebook", state);
    if (pending.user_id !== stateInfo.userId) throw new Error("Facebook authorization user mismatch.");
    const code = url.searchParams.get("code");
    if (!code) throw new Error("Facebook did not return an authorization code.");
    const shortUrl = new URL(META_GRAPH_API + "/oauth/access_token");
    shortUrl.search = new URLSearchParams({
      client_id: META_APP_ID, client_secret: META_APP_SECRET,
      redirect_uri: FACEBOOK_REDIRECT_URI, code,
    }).toString();
    const shortToken = await socialFetchJson("facebook", shortUrl.toString());
    const longUrl = new URL(META_GRAPH_API + "/oauth/access_token");
    longUrl.search = new URLSearchParams({
      grant_type: "fb_exchange_token", client_id: META_APP_ID,
      client_secret: META_APP_SECRET, fb_exchange_token: shortToken.access_token,
    }).toString();
    const longToken = await socialFetchJson("facebook", longUrl.toString());
    const pagesUrl = new URL(META_GRAPH_API + "/me/accounts");
    pagesUrl.search = new URLSearchParams({
      fields: "id,name,access_token,picture.type(large)", limit: "100",
      access_token: longToken.access_token || shortToken.access_token,
    }).toString();
    const pages = await socialFetchJson("facebook", pagesUrl.toString());
    const page = (pages.data || []).find(item => item.id && item.access_token);
    if (!page) throw new Error("No Facebook Page with publishing access was found. Give your Facebook user the CREATE_CONTENT task on a Page and approve the Page permissions in Meta.");
    await saveSocialAccount("facebook", pending.user_id, {
      workspace_id: pending.workspace_id,
      account_id: String(page.id), display_name: page.name || "Facebook Page",
      avatar_url: page.picture?.data?.url || null, access_token: page.access_token,
      expires_in: Number(longToken.expires_in) || 60 * 86400,
      metadata: { page_name: page.name || null },
    });
    socialRedirect(res, "facebook");
  } catch (error) { socialCallbackError(res, "facebook", error); }
});

// LinkedIn member publishing (w_member_social). Organization publishing requires a separate LinkedIn approval.
route("POST", "/api/linkedin/auth/url", async ({ res, user }) => {
  if (!LINKEDIN_ENABLED) throw new HttpError(503, "Set LINKEDIN_CLIENT_ID and LINKEDIN_CLIENT_SECRET on Render first.", "LINKEDIN_NOT_CONFIGURED");
  const url = new URL("https://www.linkedin.com/oauth/v2/authorization");
  url.search = new URLSearchParams({
    response_type: "code", client_id: LINKEDIN_CLIENT_ID,
    redirect_uri: LINKEDIN_REDIRECT_URI, scope: "openid profile w_member_social",
    // Ask LinkedIn to authenticate the member again instead of silently
    // reusing the browser's previously authenticated LinkedIn session.
    prompt: "login",
  }).toString();
  sendJson(res, 200, { success: true, url: await beginSocialOAuth("linkedin", user, url) });
}, { auth: true });

route("GET", "/auth/linkedin/callback", async ({ res, url }) => {
  try {
    if (url.searchParams.get("error")) throw new Error(url.searchParams.get("error_description") || url.searchParams.get("error"));
    const state = url.searchParams.get("state");
    const info = extractOAuthState("linkedin", state);
    if (info.error) throw new Error("LinkedIn authorization state is invalid or expired.");
    const pending = await consumeSocialOAuthState("linkedin", state);
    if (pending.user_id !== info.userId) throw new Error("LinkedIn authorization user mismatch.");
    const code = url.searchParams.get("code");
    if (!code) throw new Error("LinkedIn did not return an authorization code.");
    const token = await socialFetchJson("linkedin", "https://www.linkedin.com/oauth/v2/accessToken", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code", code,
        redirect_uri: LINKEDIN_REDIRECT_URI,
        client_id: LINKEDIN_CLIENT_ID, client_secret: LINKEDIN_CLIENT_SECRET,
      }),
    });
    const profile = await socialFetchJson("linkedin", "https://api.linkedin.com/v2/userinfo", {
      headers: { Authorization: "Bearer " + token.access_token },
    });
    if (!profile.sub) throw new Error("LinkedIn did not return a member ID.");

    // Prefer the UserInfo picture. If LinkedIn omits it, use the picture claim
    // from the ID token only after validating its RS256 signature and claims.
    let verifiedIdTokenClaims = null;
    if (token.id_token) {
      try {
        verifiedIdTokenClaims = await verifyLinkedInIdToken(token.id_token);
        if (verifiedIdTokenClaims?.sub && String(verifiedIdTokenClaims.sub) !== String(profile.sub)) {
          throw new Error("LinkedIn ID token and UserInfo member IDs do not match.");
        }
      } catch (idTokenError) {
        console.warn("[linkedin:callback] ID token fallback unavailable:", idTokenError?.message || idTokenError);
      }
    }
    const userInfoPicture =
      typeof profile.picture === "string" && profile.picture.startsWith("https://")
        ? profile.picture
        : null;
    const idTokenPicture =
      typeof verifiedIdTokenClaims?.picture === "string" &&
      verifiedIdTokenClaims.picture.startsWith("https://")
        ? verifiedIdTokenClaims.picture
        : null;
    const linkedinProfilePicture = userInfoPicture || idTokenPicture;

    // LinkedIn may omit the optional OIDC "picture" claim. Preserve a photo
    // already stored for the same member, but log when neither signed source
    // provides a new one so the LinkedIn app permissions can be checked.
    if (!linkedinProfilePicture) {
      console.warn("[linkedin:callback] LinkedIn returned no profile picture claim in UserInfo or the verified ID token. Check OIDC product access and the member's profile photo.");
    }
    const { data: previousLinkedInAccount, error: previousLinkedInAccountError } = await supabaseAdmin
      .from("social_accounts")
      .select("avatar_url")
      .eq("workspace_id", pending.workspace_id)
      .eq("provider", "linkedin")
      .maybeSingle();
    if (previousLinkedInAccountError) {
      throw dbError("social_accounts LinkedIn avatar lookup", previousLinkedInAccountError);
    }
    const linkedinAvatarUrl =
      linkedinProfilePicture || previousLinkedInAccount?.avatar_url || null;

    await saveSocialAccount("linkedin", pending.user_id, {
      workspace_id: pending.workspace_id,
      account_id: String(profile.sub), display_name: profile.name || profile.email || "LinkedIn",
      avatar_url: linkedinAvatarUrl, access_token: token.access_token,
      refresh_token: token.refresh_token || null, expires_in: token.expires_in,
      refresh_expires_in: token.refresh_token_expires_in,
    });
    socialRedirect(res, "linkedin");
  } catch (error) { socialCallbackError(res, "linkedin", error); }
});

// X OAuth 2.0 requires PKCE. The verifier is held server-side and consumed once.
route("POST", "/api/x/auth/url", async ({ res, user }) => {
  if (!X_ENABLED) throw new HttpError(503, "Set X_CLIENT_ID and X_REDIRECT_URI on Render first.", "X_NOT_CONFIGURED");
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  const url = new URL("https://x.com/i/oauth2/authorize");
  url.search = new URLSearchParams({
    response_type: "code", client_id: X_CLIENT_ID, redirect_uri: X_REDIRECT_URI,
    scope: "tweet.read users.read tweet.write offline.access",
    code_challenge: challenge, code_challenge_method: "S256",
  }).toString();
  sendJson(res, 200, { success: true, url: await beginSocialOAuth("x", user, url, { verifier }) });
}, { auth: true });

route("GET", "/auth/x/callback", async ({ res, url }) => {
  try {
    if (url.searchParams.get("error")) throw new Error(url.searchParams.get("error_description") || url.searchParams.get("error"));
    const state = url.searchParams.get("state");
    const info = extractOAuthState("x", state);
    if (info.error) throw new Error("X authorization state is invalid or expired.");
    const pending = await consumeSocialOAuthState("x", state);
    if (pending.user_id !== info.userId || !pending.verifier) throw new Error("X PKCE verification data is missing.");
    const code = url.searchParams.get("code");
    if (!code) throw new Error("X did not return an authorization code.");
    const form = new URLSearchParams({
      grant_type: "authorization_code", code, redirect_uri: X_REDIRECT_URI,
      code_verifier: pending.verifier,
    });
    const headers = { "Content-Type": "application/x-www-form-urlencoded" };
    if (X_CLIENT_SECRET) headers.Authorization = "Basic " + Buffer.from(X_CLIENT_ID + ":" + X_CLIENT_SECRET).toString("base64");
    else form.set("client_id", X_CLIENT_ID);
    const token = await socialFetchJson("x", "https://api.x.com/2/oauth2/token", { method: "POST", headers, body: form });
    const profile = await socialFetchJson("x", "https://api.x.com/2/users/me?user.fields=name,username,profile_image_url", {
      headers: { Authorization: "Bearer " + token.access_token },
    });
    if (!profile.data?.id) throw new Error("X did not return a user profile.");
    await saveSocialAccount("x", pending.user_id, {
      workspace_id: pending.workspace_id,
      account_id: String(profile.data.id),
      display_name: profile.data.username ? "@" + profile.data.username : profile.data.name,
      avatar_url: profile.data.profile_image_url || null,
      access_token: token.access_token, refresh_token: token.refresh_token || null,
      expires_in: token.expires_in,
    });
    socialRedirect(res, "x");
  } catch (error) { socialCallbackError(res, "x", error); }
});

// Mastodon is federated: each user supplies their public instance hostname.
route("POST", "/api/mastodon/auth/url", async ({ res, user, req }) => {
  const body = await getJsonBody(req);
  const instance = normalizeMastodonInstance(body.instance);
  const redirectUri = MASTODON_REDIRECT_URI;
  const app = await socialFetchJson("mastodon", instance + "/api/v1/apps", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      client_name: "Stone",
      redirect_uris: redirectUri,
      scopes: "read:accounts write:statuses",
      website: APP_URL,
    }),
  });
  if (!app.client_id || !app.client_secret) throw new HttpError(502, "Mastodon did not return application credentials.", "MASTODON_APP_REGISTRATION_FAILED");
  const url = new URL(instance + "/oauth/authorize");
  url.search = new URLSearchParams({
    response_type: "code", client_id: app.client_id, redirect_uri: redirectUri,
    scope: "read:accounts write:statuses",
  }).toString();
  sendJson(res, 200, {
    success: true,
    url: await beginSocialOAuth("mastodon", user, url, {
      instance_url: instance, client_id: app.client_id, client_secret: app.client_secret,
    }),
  });
}, { auth: true });

route("GET", "/auth/mastodon/callback", async ({ res, url }) => {
  try {
    if (url.searchParams.get("error")) throw new Error(url.searchParams.get("error_description") || url.searchParams.get("error"));
    const state = url.searchParams.get("state");
    const info = extractOAuthState("mastodon", state);
    if (info.error) throw new Error("Mastodon authorization state is invalid or expired.");
    const pending = await consumeSocialOAuthState("mastodon", state);
    if (pending.user_id !== info.userId || !pending.instance_url || !pending.client_id || !pending.client_secret) {
      throw new Error("Mastodon instance authorization data is missing.");
    }
    const code = url.searchParams.get("code");
    if (!code) throw new Error("Mastodon did not return an authorization code.");
    const token = await socialFetchJson("mastodon", pending.instance_url + "/oauth/token", {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code", code,
        client_id: pending.client_id, client_secret: pending.client_secret,
        redirect_uri: MASTODON_REDIRECT_URI, scope: "read:accounts write:statuses",
      }),
    });
    const profile = await socialFetchJson("mastodon", pending.instance_url + "/api/v1/accounts/verify_credentials", {
      headers: { Authorization: "Bearer " + token.access_token },
    });
    if (!profile.id) throw new Error("Mastodon did not return an account profile.");
    await saveSocialAccount("mastodon", pending.user_id, {
      workspace_id: pending.workspace_id,
      account_id: String(profile.id),
      display_name: profile.acct ? "@" + profile.acct : profile.username,
      avatar_url: profile.avatar || null, access_token: token.access_token,
      expires_in: token.expires_in || null, instance_url: pending.instance_url,
      client_id: pending.client_id, client_secret: pending.client_secret,
    });
    socialRedirect(res, "mastodon");
  } catch (error) { socialCallbackError(res, "mastodon", error); }
});

// Bluesky uses an app password created by the account owner. It is sent once,
// never stored; only the returned access/refresh JWTs are encrypted in Supabase.
route("POST", "/api/bluesky/connect", async ({ res, user, req }) => {
  await assertChannelConnectionAllowed(user, "bluesky");
  if (!TOKEN_ENCRYPTION_KEY) throw new HttpError(503, "TOKEN_ENCRYPTION_KEY must be configured before connecting Bluesky.", "TOKEN_ENCRYPTION_REQUIRED");
  const body = await getJsonBody(req);
  const identifier = String(body.identifier || "").trim();
  const appPassword = String(body.appPassword || "").trim();
  if (!identifier || !appPassword || identifier.length > 320 || appPassword.length > 200) {
    throw new HttpError(400, "Enter your Bluesky handle and an app password.", "BLUESKY_CREDENTIALS_REQUIRED");
  }
  const session = await socialFetchJson("bluesky", BLUESKY_PDS_URL + "/xrpc/com.atproto.server.createSession", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ identifier, password: appPassword }),
  }, 20000);
  if (!session.accessJwt || !session.refreshJwt || !session.did) {
    throw new HttpError(502, "Bluesky did not return a complete session.", "BLUESKY_SESSION_FAILED");
  }
  let profile = null;
  try {
    const profileUrl = new URL(BLUESKY_PDS_URL + "/xrpc/app.bsky.actor.getProfile");
    profileUrl.searchParams.set("actor", session.did);
    profile = await socialFetchJson("bluesky", profileUrl.toString(), {
      headers: { Authorization: "Bearer " + session.accessJwt },
    }, 15000);
  } catch (profileError) {
    console.warn("[bluesky] profile lookup failed during connect:", profileError?.message || profileError);
  }
  const avatarUrl = typeof profile?.avatar === "string" ? profile.avatar : null;
  const displayName = profile?.handle ? "@" + profile.handle : (session.handle ? "@" + session.handle : identifier);
  await saveSocialAccount("bluesky", user.id, {
    workspace_id: user.workspace_id,
    account_id: session.did, display_name: displayName, avatar_url: avatarUrl,
    access_token: session.accessJwt, refresh_token: session.refreshJwt,
    expires_in: 90 * 60, instance_url: BLUESKY_PDS_URL,
  });
  sendJson(res, 200, {
    success: true, connected: true,
    account: { display_name: displayName, avatar_url: avatarUrl, account_id: session.did },
  });
}, { auth: true });

for (const provider of SOCIAL_MANAGED_PROVIDERS) {
  route("GET", "/api/" + provider.replace("_", "-") + "/status", async ({ res, user }) => {
    sendJson(res, 200, await socialAccountStatus(provider, user.id, user.workspace_id));
  }, { auth: true });
  route("DELETE", "/api/" + provider.replace("_", "-") + "/disconnect", async ({ res, user }) => {
    const { error } = await supabaseAdmin.from("social_accounts").delete()
      .eq("workspace_id", user.workspace_id).eq("provider", provider);
    if (error) throw dbError("social_accounts.delete " + provider, error);
    sendJson(res, 200, { success: true });
  }, { auth: true });
}

// ============================================================
// SERVER
// ============================================================
const providerGuards = [
  ["/api/tiktok/", tiktokEnabled, "TikTok"],
  ["/api/pinterest/", pinterestEnabled, "Pinterest"],
  ["/api/youtube/", youtubeEnabled, "YouTube"],
  ["/api/googledrive/", gdriveEnabled, "Google Drive"],
  ["/api/googlephotos/", gphotosEnabled, "Google Photos"],
  ["/api/canva/", canvaEnabled, "Canva"],
  ["/api/dropbox/", dropboxEnabled, "Dropbox"],
  ["/api/instagram/", instagramEnabled, "Instagram"],
  ["/api/threads/", threadsEnabled, "Threads"],
];

// Routes authentifiées accessibles AVANT d'avoir passé le défi MFA.
const MFA_GATE_EXEMPT = new Set([
  "GET /api/user",
  "GET /api/user/profile",
  "GET /api/auth/mfa/status",
  "GET /api/mfa/factors",
  "POST /api/mfa/verify",
  "POST /api/mfa/recovery-codes/verify",
  "POST /api/mfa/passkeys/authenticate/options",
  "POST /api/mfa/passkeys/authenticate/verify",
]);

const server = createServer(async (req, res) => {
  const requestId = newRequestId();
  console.log(
    `[${requestId}] → ${req.method} ${String(req.url || "").split("?")[0]} origin=${req.headers.origin || "-"} host=${req.headers.host || "-"}`
  );
  res.on("finish", () => {
    console.log(`[${requestId}] ← ${res.statusCode} ${req.method} ${String(req.url || "").split("?")[0]}`);
  });
  setSecurityHeaders(res);
  try {
    setCorsHeaders(req, res);
  } catch (corsError) {
    console.error(`[${requestId}] CORS error:`, corsError);
  }

  if (req.method === "OPTIONS") {
    res.writeHead(204, { "Content-Length": "0" });
    res.end();
    return;
  }

  let routeLabel = `${req.method} ${String(req.url || "").split("?")[0]}`;
  try {
    const url = new URL(req.url || "/", `http://${req.headers.host || `localhost:${PORT}`}`);
    const pathname = url.pathname.length > 1 ? url.pathname.replace(/\/+$/, "") : url.pathname;
    routeLabel = `${req.method} ${pathname}`;

    if (req.method === "GET" || req.method === "HEAD") {
      let decodedPath = pathname;
      try {
        decodedPath = decodeURIComponent(pathname);
      } catch {
        // ignore
      }
      if (decodedPath === `/api/media/tiktok/${TIKTOK_VERIFICATION_NAME}.txt`) {
        res.writeHead(200, {
          "Content-Type": "text/plain; charset=utf-8",
          "Content-Length": Buffer.byteLength(TIKTOK_VERIFICATION_NAME),
          "Cache-Control": "no-store",
        });
        res.end(req.method === "HEAD" ? undefined : TIKTOK_VERIFICATION_NAME);
        return;
      }
      const mediaMatch = pathname.match(/^\/api\/media\/tiktok\/((?:[0-9a-f-]{36}\/)?[a-f0-9]{32}\.(?:jpg|webp))$/);
      if (mediaMatch) {
        enforce(limiterMedia, getClientIp(req));
        await serveTikTokMedia(req, res, mediaMatch[1]);
        return;
      }
    }

    const isStripeWebhook = req.method === "POST" && pathname === "/api/stripe/webhook";
    const isHealth = req.method === "GET" && pathname === "/api/health";
    const isTiktokWebhook = req.method === "POST" && pathname === "/api/tiktok/webhook";
    if (isTiktokWebhook) {
      enforce(limiterTiktokWebhook, getClientIp(req));
    } else if (!isStripeWebhook && !isHealth) {
      enforce(pickLimiter(pathname), getClientIp(req));
    }

    for (const [prefix, enabled, name] of providerGuards) {
      if (pathname.startsWith(prefix) && !enabled) {
        throw new HttpError(500, `${name} is not configured`);
      }
    }

    if (pathname.startsWith("/api/pinterest/") && pinterestConfigError) {
      console.error(`[${requestId}] Pinterest config: ${pinterestConfigError}`);
      throw new HttpError(500, "Pinterest configuration is inconsistent (sandbox / production mismatch)", "PINTEREST_CONFIG_INVALID");
    }

    const entry = routes.get(`${req.method} ${pathname}`);
    if (!entry) {
      sendJson(res, 404, {
        success: false,
        error: "Route not found",
        path: pathname,
        method: req.method,
      });
      return;
    }

    const ctx = { req, res, url, requestId, user: null, token: null };

    if (entry.auth) {
      const { user, token, error, code } = await getAuthenticatedUser(req);
      if (!user) {
        sendJson(res, 401, { success: false, error, code });
        return;
      }
      // Workspace selection is untrusted client input: resolve it through
      // the membership table before exposing it to any authenticated route.
      const workspaceScopedRequest =
        /^\/api\/(posts|tags|groups|saved-replies|ideas)(\/|$)/.test(pathname) ||
        /^\/api\/(tiktok|pinterest|youtube|google-drive|google-photos|canva|dropbox|instagram|threads|facebook|linkedin|x|bluesky|mastodon)(\/|$)/.test(pathname) ||
        /(?:oauth|connect|disconnect|social-account|channels?)/i.test(pathname);
      ctx.user = user;
      ctx.token = token;

      // MFA is checked before workspace lookups so an unverified session never
      // reaches workspace data or its membership queries.
      if (!MFA_GATE_EXEMPT.has(`${req.method} ${pathname}`) && (await mfaGatePending(user, token))) {
        throw new HttpError(
          403,
          "Two-factor verification required. Complete the MFA challenge, then try again.",
          "MFA_REQUIRED"
        );
      }

      // Uploads validate and reject oversized/unsupported media before resolving
      // the active workspace, keeping the streaming safety limits independent.
      const deferPostWorkspace = pathname === "/api/posts" && req.method === "POST";
      const workspaceId = workspaceScopedRequest && !deferPostWorkspace
        ? await resolveWorkspaceIdForUser(user.id, req.headers["x-stone-workspace-id"])
        : null;
      if (workspaceId) ctx.user = { ...user, workspace_id: workspaceId };
      ctx.workspaceId = workspaceId;
    }

    await workspaceRequestContext.run(
      { userId: ctx.user?.id || null, workspaceId: ctx.user?.workspace_id || null },
      () => entry.handler(ctx)
    );
  } catch (error) {
    if (error instanceof HttpError) {
      if (error.status >= 500) console.error(`[${requestId}] ${routeLabel}:`, error.message);
      sendJson(
        res,
        error.status,
        {
          success: false,
          error: error.message,
          code: error.code || undefined,
          retryAfter: error.retryAfter || undefined,
          request_id: error.status >= 500 ? requestId : undefined,
        },
        error.headers
      );
      return;
    }
    internalErrorResponse(res, requestId, error, routeLabel);
  }
});

server.keepAliveTimeout = 65_000;
server.headersTimeout = 66_000;
server.requestTimeout = 5 * 60_000;

server.listen(PORT, "0.0.0.0", async () => {
  console.log(`Stone server running on port ${PORT}`);
  console.log(`  NODE_ENV        : ${env("NODE_ENV") || "(non défini)"}`);
  console.log(`  TRUST_PROXY     : ${TRUST_PROXY ? `1 (${TRUST_PROXY_HOPS} hop)` : "0"}`);
  console.log(`  Token encryption: ${TOKEN_ENCRYPTION_KEY ? "on" : "off"}`);
  if (!TOKEN_ENCRYPTION_KEY && (env("NODE_ENV") === "production" || env("RENDER"))) {
    console.warn("  ⚠ TOKEN_ENCRYPTION_KEY is not set: OAuth tokens are stored in clear text.");
  }
  console.log(`  MFA             : proxy /api/mfa/* → Supabase /auth/v1/factors*`);
  console.log(`  MFA policy      : AAL2 requis pour profil, avatar, mot de passe et gestion MFA`);
  console.log(`  Video uploads   : max ${MAX_VIDEO_UPLOADS} concurrent(s)`);
  console.log(`  TikTok mode     : ${TIKTOK_SANDBOX ? "SANDBOX" : "auditée"}${TIKTOK_FORCE_DRAFT ? " + FORCE_DRAFT" : ""}`);
  console.log(`  TikTok photos   : ${PUBLIC_API_URL ? PUBLIC_API_URL : "désactivé"}${PUBLIC_API_URL_SOURCE ? ` (via ${publicApiSourceLabel(PUBLIC_API_URL_SOURCE)})` : ""}`);
  console.log(`  Pinterest       : ${pinterestUsable ? PINTEREST_ENVIRONMENT.toUpperCase() : "désactivé"}`);
  console.log(`  YouTube publish : ${youtubeEnabled && YOUTUBE_SCOPES.split(" ").includes(YOUTUBE_UPLOAD_SCOPE) ? "activée" : "désactivée"}`);
  console.log(`  YouTube read    : ${youtubeEnabled ? "vidéos + commentaires activés" : "désactivé"}`);
  console.log(`  YouTube scopes  : ${YOUTUBE_SCOPES}`);
  console.log(`  Google Drive    : ${gdriveEnabled ? "activé" : "désactivé"}`);
  console.log(`  Google Photos   : ${gphotosEnabled ? "activé" : "désactivé"}`);
  console.log(`  Canva           : ${canvaEnabled ? "activé" : "désactivé"}`);
  console.log(`  Dropbox         : ${dropboxEnabled ? "activé" : "désactivé"}`);
  console.log(`  Instagram       : ${instagramEnabled ? "activé" : "désactivé"}`);
  console.log(`  Threads         : ${threadsEnabled ? "activé" : "désactivé"}`);
  console.log(`  Tags            : activé (max ${MAX_TAGS_PER_USER} par utilisateur)`);
  console.log(`  Groups          : activé (max ${MAX_GROUPS_PER_USER} par utilisateur)`);
  console.log(`  Saved replies   : activé (max ${MAX_SAVED_REPLIES_PER_USER} par utilisateur)`);
  console.log(`  Scheduled posts : activé (${MAX_POST_FILES} fichiers max / post, ${MAX_POST_FILE_SIZE / 1024 / 1024} MB par fichier)`);
  console.log(`  Stripe checkout : success ${STRIPE_SUCCESS_URL} · cancel ${STRIPE_CANCEL_URL}`);
  console.log(`  Diagnostic      : en-tête X-Stone-Server: 1 ajouté à toutes les réponses`);

  try {
    await ensurePostMediaBucket();
    console.log(`  Post media      : bucket "${POST_MEDIA_BUCKET}" prêt`);
  } catch (error) {
    console.warn(`  Post media      : initialisation échouée (${error?.message || error})`);
  }

  const postsTimer = setInterval(() => {
    void publishDueScheduledPosts();
  }, POSTS_PUBLISH_INTERVAL_MS);
  postsTimer.unref?.();

  setTimeout(() => void publishDueScheduledPosts(), 5_000).unref?.();

  if (tiktokEnabled) {
    try {
      await ensureTikTokMediaBucket();
      console.log(`  TikTok bucket   : ${TIKTOK_MEDIA_BUCKET} prêt`);
    } catch (error) {
      console.warn(`  TikTok bucket   : initialisation échouée (${error?.message || error})`);
    }
    const sweepTimer = setInterval(() => {
      void sweepTikTokMedia();
    }, 30 * 60 * 1000);
    sweepTimer.unref?.();
    setTimeout(() => void sweepTikTokMedia(), 5 * 60 * 1000).unref?.();
  }
});

server.on("error", (error) => {
  if (error.code === "EADDRINUSE") {
    console.error(`Le port ${PORT} est déjà utilisé.`);
  } else {
    console.error("Server error:", error);
  }
});

server.on("clientError", (error, socket) => {
  if (socket.writable) {
    socket.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
  } else {
    socket.destroy();
  }
});

let shuttingDown = false;
function shutdown(signal, exitCode = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log(`
${signal} reçu — arrêt du serveur...`);
  server.close(() => {
    console.log("Serveur arrêté proprement.");
    process.exit(exitCode);
  });
  server.closeIdleConnections?.();
  setTimeout(() => {
    console.error("Arrêt forcé : connexions encore ouvertes.");
    process.exit(1);
  }, 10_000).unref?.();
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
process.on("unhandledRejection", (reason) => {
  console.error("Unhandled rejection:", reason);
});
process.on("uncaughtException", (error) => {
  console.error("Uncaught exception:", error);
  shutdown("uncaughtException", 1);
});