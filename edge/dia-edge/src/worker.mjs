/**
 * dia-edge — Filtre de bord anti-bruit Cloudflare Workers pour DiscoverIA V1 (DR3-07 §3.7, J4).
 *
 * Couches appliquees AVANT le tunnel vers l'origine :
 * 1. Hygiene de chemin (blocage %2f, %5c, %00, ..).
 * 2. Interrupteur global L0..L3 lu depuis KV (EDGE_STATE / write_level, defaut L1).
 * 3. Plafond de taille strict (4 Mio pour JSON/batches, 32 Mio pour PUT blobs), rejet Transfer-Encoding chunked.
 * 4. Normalisation IPv6 /64 et IPv4 /32 + hachage sel ephemere (zero IP brute journalisee ou stockee).
 * 5. Limite de debit par sous-reseau /64 (ecritures et voie d'essai).
 * 6. Liste d'invites pseudonyme avant l'origine (X-DiscoverIA-Key ou fleet_key sur /v1/batches).
 * 7. Limite de debit par cle invitee (divisee par 2 en L1).
 *
 * Zero dependance externe ; testable directement sous Node.js >= 20 et Cloudflare Workers.
 */

export const MAX_BATCH_BYTES = 4 * 1024 * 1024;
export const MAX_BLOB_BYTES = 32 * 1024 * 1024;
export const MAX_LIMITER_BUCKETS = 10_000;

const KEY_ID_RE = /^ed25519:[A-Za-z0-9_-]{43}$/;
const BAD_RAW_PATH_RE = /%2[fF]|%5[cC]|%00|\\/;
const VALID_LEVELS = new Set(["L0", "L1", "L2", "L3"]);

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "Content-Security-Policy": "default-src 'none'",
  "X-DiscoverIA-Edge": "dia-edge/1",
};

/**
 * Rejette toute tentative de traversee ou separateur encode.
 * @param {string} pathname
 * @returns {string|null}
 */
export function sanitizePath(pathname) {
  if (typeof pathname !== "string" || !pathname.startsWith("/")) return null;
  if (BAD_RAW_PATH_RE.test(pathname)) return null;
  const segs = pathname.split("/");
  const out = [];
  for (const seg of segs) {
    let dec;
    try {
      dec = decodeURIComponent(seg);
    } catch {
      return null;
    }
    if (dec === ".." || dec === "." || dec.includes("/") || dec.includes("\\") || dec.includes("\0")) {
      return null;
    }
    out.push(dec);
  }
  return out.join("/");
}

/**
 * Normalise une adresse IPv4 en /32 et IPv6 en /64 sans jamais conserver l'IP brute en sortie.
 * @param {string} ipRaw
 * @returns {string}
 */
export function normalizeSubnet(ipRaw) {
  let raw = (ipRaw || "").trim();
  if (raw.startsWith("[") && raw.includes("]")) {
    raw = raw.slice(1, raw.indexOf("]"));
  }
  const zoneIdx = raw.indexOf("%");
  if (zoneIdx !== -1) raw = raw.slice(0, zoneIdx);

  // IPv4 strict
  const v4Parts = raw.split(".");
  if (v4Parts.length === 4 && !raw.includes(":")) {
    const nums = v4Parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
    if (nums.every((n) => n >= 0 && n <= 255)) {
      return `${nums.join(".")}/32`;
    }
    return "invalid/0";
  }

  // IPv6 (y compris ::ffff:a.b.c.d)
  if (raw.includes(":")) {
    const v4Mapped = raw.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/i);
    if (v4Mapped) {
      return normalizeSubnet(v4Mapped[1]);
    }
    const groups = expandIPv6(raw);
    if (!groups) return "invalid/0";
    // Garde strictement les 4 premiers hextets (/64)
    return `${groups.slice(0, 4).join(":")}::/64`;
  }

  return "invalid/0";
}

function expandIPv6(addr) {
  const halves = addr.split("::");
  if (halves.length > 2) return null;
  const parsePart = (part) => {
    if (!part) return [];
    const items = part.split(":");
    const out = [];
    for (const item of items) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(item)) return null;
      out.push(item.toLowerCase().padStart(4, "0"));
    }
    return out;
  };
  const left = parsePart(halves[0]);
  if (!left) return null;
  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }
  const right = parsePart(halves[1]);
  if (!right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...Array(missing).fill("0000"), ...right];
}

/**
 * Hache une chaine de sous-reseau avec un sel ephemere en memoire (zero PII persistee).
 * @param {string} salt
 * @param {string} value
 * @returns {Promise<string>}
 */
async function hashBucket(salt, value) {
  const data = new TextEncoder().encode(`${salt}|${value}`);
  const digest = await crypto.subtle.digest("SHA-256", data);
  const bytes = new Uint8Array(digest).slice(0, 16);
  let hex = "";
  for (const b of bytes) hex += b.toString(16).padStart(2, "0");
  return hex;
}

/**
 * Limiteur a fenetre glissante borne en memoire d'isolat (fallback et tests deterministes).
 */
export class SlidingWindowLimiter {
  constructor(windowMs = 60_000, maxBuckets = MAX_LIMITER_BUCKETS) {
    this.windowMs = windowMs;
    this.maxBuckets = Math.max(16, maxBuckets);
    /** @type {Map<string, number[]>} */
    this.buckets = new Map();
    this.ops = 0;
  }

  _sweep(cutoff) {
    for (const [k, arr] of this.buckets) {
      if (arr.length === 0 || arr[arr.length - 1] <= cutoff) {
        this.buckets.delete(k);
      }
    }
    while (this.buckets.size > this.maxBuckets) {
      const oldest = this.buckets.keys().next().value;
      this.buckets.delete(oldest);
    }
  }

  checkAndConsume(bucket, limit, nowMs = Date.now()) {
    const cutoff = nowMs - this.windowMs;
    this.ops += 1;
    if (this.ops % 256 === 0 || this.buckets.size >= this.maxBuckets) {
      this._sweep(cutoff);
    }
    let arr = this.buckets.get(bucket);
    if (!arr) {
      while (this.buckets.size >= this.maxBuckets) {
        const oldest = this.buckets.keys().next().value;
        this.buckets.delete(oldest);
      }
      arr = [];
    } else {
      // LRU refresh
      this.buckets.delete(bucket);
    }
    while (arr.length > 0 && arr[0] <= cutoff) {
      arr.shift();
    }
    this.buckets.set(bucket, arr);
    if (arr.length >= limit) {
      const waitMs = Math.max(1000, this.windowMs - (nowMs - arr[0]) + 1000);
      return { allowed: false, retryAfter: Math.ceil(waitMs / 1000) };
    }
    arr.push(nowMs);
    return { allowed: true, retryAfter: 0 };
  }
}

function problemResponse(status, code, detail, retryAfter = null) {
  const payload = {
    type: `https://discoveria.ai/problems/${code}`,
    title: code,
    status,
    code,
    detail,
  };
  const headers = {
    "Content-Type": "application/problem+json; charset=utf-8",
    ...SECURITY_HEADERS,
  };
  if (retryAfter !== null && retryAfter !== undefined) {
    headers["Retry-After"] = String(Math.max(1, Math.trunc(retryAfter)));
  }
  return new Response(JSON.stringify(payload), { status, headers });
}

function classifyRoute(method, path) {
  if (method === "GET" || method === "HEAD") {
    if (path === "/v1/ops/metrics") return { kind: "ops", maxBytes: 0 };
    if (
      path === "/healthz" ||
      path.startsWith("/v1/objects/") ||
      path.startsWith("/v1/blobs/sha256/") ||
      path.startsWith("/v1/packs/") ||
      (path.startsWith("/v1/propositions/") && path.endsWith("/status"))
    ) {
      return { kind: "read", maxBytes: 0 };
    }
    return { kind: "unknown", maxBytes: 0 };
  }
  if (method === "POST") {
    if (path === "/v1/impasses/check" || (path.startsWith("/v1/propositions/") && path.endsWith("/resolve"))) {
      return { kind: "trial", maxBytes: MAX_BATCH_BYTES };
    }
    if (path === "/v1/batches") return { kind: "write_batch", maxBytes: MAX_BATCH_BYTES };
    if (path === "/v1/leases" || (path.startsWith("/v1/leases/") && path.endsWith("/progress"))) {
      return { kind: "write", maxBytes: MAX_BATCH_BYTES };
    }
    if (path === "/v1/ops/write-level") return { kind: "ops", maxBytes: 4096 };
    return { kind: "unknown", maxBytes: 0 };
  }
  if (method === "PUT" && path.startsWith("/v1/blobs/sha256/")) {
    return { kind: "write", maxBytes: MAX_BLOB_BYTES };
  }
  if (method === "DELETE" && path.startsWith("/v1/leases/")) {
    return { kind: "write", maxBytes: 0 };
  }
  return { kind: "unknown", maxBytes: 0 };
}

function effectiveLimit(base, level) {
  return level === "L1" ? Math.max(1, Math.floor(base / 2)) : Math.max(1, base);
}

/**
 * Cree une instance testable du handler dia-edge avec etat de limiteurs isole.
 */
export function createEdgeHandler(options = {}) {
  const salt = options.salt || `${Date.now()}-${Math.random().toString(36).slice(2)}`;
  const nowFn = options.nowFn || (() => Date.now());
  const upstreamFetch = options.upstreamFetch || ((req) => fetch(req));

  const subnetWriteLimiter = new SlidingWindowLimiter(60_000, MAX_LIMITER_BUCKETS);
  const subnetTrialLimiter = new SlidingWindowLimiter(60_000, MAX_LIMITER_BUCKETS);
  const keyWriteLimiter = new SlidingWindowLimiter(60_000, MAX_LIMITER_BUCKETS);

  async function loadEdgeState(env) {
    let writeLevel = (env?.DEFAULT_WRITE_LEVEL || "L1").toUpperCase();
    /** @type {Map<string, {role: string, rate_per_min: number}>} */
    const invites = new Map();

    if (env?.EDGE_STATE && typeof env.EDGE_STATE.get === "function") {
      const kvLvl = await env.EDGE_STATE.get("write_level");
      if (kvLvl && VALID_LEVELS.has(kvLvl.trim().toUpperCase())) {
        writeLevel = kvLvl.trim().toUpperCase();
      }
      const rawInv = await env.EDGE_STATE.get("invites_v1");
      if (rawInv) {
        try {
          const parsed = JSON.parse(rawInv);
          const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed?.keys) ? parsed.keys : [];
          for (const entry of list) {
            if (entry && typeof entry.key_id === "string" && KEY_ID_RE.test(entry.key_id)) {
              invites.set(entry.key_id, {
                role: entry.role === "founder" ? "founder" : "invited",
                rate_per_min: Number.isInteger(entry.rate_per_min) && entry.rate_per_min > 0 ? entry.rate_per_min : 60,
              });
            }
          }
        } catch {
          // Liste corrompue -> fail-closed (invites vide)
        }
      }
    }

    if (!VALID_LEVELS.has(writeLevel)) {
      writeLevel = "L1";
    }
    return { writeLevel, invites };
  }

  async function checkNativeOrLocalLimit(nativeBinding, localLimiter, bucketKey, limit, nowMs) {
    // Le limiteur local applique toujours le plafond L0/L1 exact dans l'isolat ;
    // si un binding natif Cloudflare [[ratelimits]] est configure, il s'applique en plus globalement.
    const localRes = localLimiter.checkAndConsume(bucketKey, limit, nowMs);
    if (!localRes.allowed) return localRes;
    if (nativeBinding && typeof nativeBinding.limit === "function") {
      const nativeRes = await nativeBinding.limit({ key: bucketKey });
      if (!nativeRes?.success) {
        return { allowed: false, retryAfter: 60 };
      }
    }
    return { allowed: true, retryAfter: 0 };
  }

  async function forwardToOrigin(request, env, cleanPath, bufferedBody = null) {
    const originBase = (env?.ORIGIN_URL || "").replace(/\/+$/, "");
    if (!originBase) {
      return problemResponse(503, "origin_not_configured", "ORIGIN_URL binding is missing.");
    }
    const url = new URL(request.url);
    const targetUrl = `${originBase}${cleanPath}${url.search}`;
    const fwdHeaders = new Headers(request.headers);
    fwdHeaders.set("X-DiscoverIA-Edge", "dia-edge/1");

    const init = {
      method: request.method,
      headers: fwdHeaders,
      redirect: "manual",
    };
    if (request.method !== "GET" && request.method !== "HEAD") {
      init.body = bufferedBody !== null ? bufferedBody : request.body;
      if (bufferedBody === null && request.body !== null) {
        init.duplex = "half";
      }
    }

    const originReq = new Request(targetUrl, init);
    const originResp = await upstreamFetch(originReq);
    const respHeaders = new Headers(originResp.headers);
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) {
      respHeaders.set(k, v);
    }
    return new Response(originResp.body, {
      status: originResp.status,
      statusText: originResp.statusText,
      headers: respHeaders,
    });
  }

  return {
    async fetch(request, env = {}) {
      const url = new URL(request.url);
      const cleanPath = sanitizePath(url.pathname);
      if (!cleanPath) {
        return problemResponse(400, "invalid_path", "Malformed or unsafe request path.");
      }

      const route = classifyRoute(request.method, cleanPath);
      if (route.kind === "unknown") {
        return problemResponse(404, "not_found", "Unknown DiscoverIA V1 endpoint.");
      }

      // Les lectures publiques immuables passent directement (cache Cloudflare / R2 / origine)
      if (route.kind === "read") {
        return forwardToOrigin(request, env, cleanPath);
      }

      const nowMs = nowFn();
      const { writeLevel, invites } = await loadEdgeState(env);

      // Rejet Transfer-Encoding chunked et Content-Length invalide/surdimensionne avant lecture
      if (route.maxBytes > 0) {
        if (request.headers.has("Transfer-Encoding")) {
          return problemResponse(411, "chunked_not_supported", "Explicit Content-Length required.");
        }
        const rawLen = request.headers.get("Content-Length");
        if (rawLen === null && request.method === "PUT") {
          return problemResponse(411, "content_length_required", "Content-Length header is required for PUT.");
        }
        if (rawLen !== null) {
          if (!/^\d+$/.test(rawLen.trim())) {
            return problemResponse(400, "invalid_content_length", "Content-Length must be a non-negative integer.");
          }
          const contentLen = Number(rawLen.trim());
          if (!Number.isSafeInteger(contentLen) || contentLen > route.maxBytes) {
            return problemResponse(413, "payload_too_large", `Payload exceeds limit of ${route.maxBytes} bytes.`);
          }
        }
      }

      const clientIp = request.headers.get("CF-Connecting-IP") || request.headers.get("X-Forwarded-For")?.split(",")[0] || "127.0.0.1";
      const subnetNorm = normalizeSubnet(clientIp);
      const subnetBucket = await hashBucket(salt, subnetNorm);

      // Routes operateur (/v1/ops/*) : reservees aux cles fondatrices meme en L2/L3 !
      if (route.kind === "ops") {
        const keyId = (request.headers.get("X-DiscoverIA-Key") || "").trim();
        const inv = KEY_ID_RE.test(keyId) ? invites.get(keyId) : null;
        if (!inv || inv.role !== "founder") {
          return problemResponse(403, "R-FOUNDER-REQUIRED", "Signed founder key required for ops endpoint.");
        }
        return forwardToOrigin(request, env, cleanPath);
      }

      // Voie d'essai sans compte (POST /v1/impasses/check, /resolve) : limitee par /64
      if (route.kind === "trial") {
        const baseTrialRpm = Number(env?.SUBNET_TRIAL_RPM) || 120;
        const effTrialRpm = writeLevel === "L1" || writeLevel === "L2" ? Math.max(1, Math.floor(baseTrialRpm / 2)) : baseTrialRpm;
        const subCheck = await checkNativeOrLocalLimit(
          env?.SUBNET_TRIAL_LIMITER,
          subnetTrialLimiter,
          `trial:${subnetBucket}`,
          effTrialRpm,
          nowMs
        );
        if (!subCheck.allowed) {
          return problemResponse(429, "R-QUOTA", "Trial rate limit exceeded for subnet /64.", subCheck.retryAfter);
        }
        return forwardToOrigin(request, env, cleanPath);
      }

      // Routes d'ecriture (write / write_batch)
      if (writeLevel === "L3") {
        return problemResponse(
          503,
          "R-READ-ONLY",
          "Writes suspended at edge (L3 read-only); reads and impasse packs remain available.",
          60
        );
      }

      // 1. Plafond par sous-reseau /64 AVANT toute inspection de cle ou de corps (porte J4 : 1 000 req / 60 s)
      const baseSubnetWriteRpm = Number(env?.SUBNET_WRITE_RPM) || 60;
      const effSubnetWriteRpm = effectiveLimit(baseSubnetWriteRpm, writeLevel);
      const subWriteCheck = await checkNativeOrLocalLimit(
        env?.SUBNET_WRITE_LIMITER,
        subnetWriteLimiter,
        `write:${subnetBucket}`,
        effSubnetWriteRpm,
        nowMs
      );
      if (!subWriteCheck.allowed) {
        return problemResponse(429, "R-QUOTA", "Write rate limit exceeded for subnet /64.", subWriteCheck.retryAfter);
      }

      // 2. Identification de la cle invitee (en-tete X-DiscoverIA-Key ou fleet_key du JSON sur /v1/batches)
      let keyId = (request.headers.get("X-DiscoverIA-Key") || "").trim();
      let bufferedBody = null;

      if (!keyId && route.kind === "write_batch") {
        const ab = await request.arrayBuffer();
        if (ab.byteLength > route.maxBytes) {
          return problemResponse(413, "payload_too_large", `Payload exceeds limit of ${route.maxBytes} bytes.`);
        }
        bufferedBody = ab;
        try {
          const parsed = JSON.parse(new TextDecoder().decode(ab));
          if (parsed && typeof parsed.fleet_key === "string") {
            keyId = parsed.fleet_key.trim();
          }
        } catch {
          return problemResponse(422, "invalid_json", "Request body must be valid JSON.");
        }
      }

      if (!KEY_ID_RE.test(keyId)) {
        return problemResponse(
          403,
          "R-INVITE-REQUIRED",
          "Valid invited Ed25519 key required to write; read routes and browser sandbox remain open."
        );
      }

      const inv = invites.get(keyId);
      if (!inv) {
        return problemResponse(
          403,
          "R-INVITE-REQUIRED",
          "Key is not in the pilot invite list; read routes and browser sandbox remain open."
        );
      }

      if (writeLevel === "L2" && inv.role !== "founder") {
        return problemResponse(
          503,
          "R-WRITE-FROZEN",
          "Writes restricted to founder keys (L2 frozen); reads and impasse packs remain available.",
          60
        );
      }

      // 3. Plafond par cle invitee (divise par 2 en L1)
      const effKeyRpm = effectiveLimit(inv.rate_per_min, writeLevel);
      const keyBucket = await hashBucket(salt, keyId);
      const keyCheck = await checkNativeOrLocalLimit(
        env?.KEY_WRITE_LIMITER,
        keyWriteLimiter,
        `key:${keyBucket}`,
        effKeyRpm,
        nowMs
      );
      if (!keyCheck.allowed) {
        return problemResponse(429, "R-QUOTA", "Per-key write rate limit exceeded.", keyCheck.retryAfter);
      }

      return forwardToOrigin(request, env, cleanPath, bufferedBody);
    },
  };
}

const defaultHandler = createEdgeHandler();
export default defaultHandler;
