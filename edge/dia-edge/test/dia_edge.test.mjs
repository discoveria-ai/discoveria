import test from "node:test";
import assert from "node:assert/strict";

import {
  createEdgeHandler,
  MAX_BATCH_BYTES,
  MAX_BLOB_BYTES,
  normalizeSubnet,
  sanitizePath,
} from "../src/worker.mjs";

const FOUNDER_KEY = "ed25519:" + "A".repeat(43);
const INVITED_KEY = "ed25519:" + "B".repeat(43);
const UNKNOWN_KEY = "ed25519:" + "C".repeat(43);

function makeMemoryKV(initial = {}) {
  const map = new Map(Object.entries(initial));
  return {
    map,
    async get(k) {
      return map.has(k) ? map.get(k) : null;
    },
    async put(k, v) {
      map.set(k, String(v));
    },
  };
}

function makeEnv(kv, overrides = {}) {
  return {
    ORIGIN_URL: "https://origin.internal",
    DEFAULT_WRITE_LEVEL: "L1",
    SUBNET_WRITE_RPM: "60",
    SUBNET_TRIAL_RPM: "120",
    EDGE_STATE: kv,
    ...overrides,
  };
}

function makeInvitesJson() {
  return JSON.stringify({
    keys: [
      { key_id: FOUNDER_KEY, role: "founder", pseudonym: "founder-1", rate_per_min: 100 },
      { key_id: INVITED_KEY, role: "invited", pseudonym: "tester-1", rate_per_min: 20 },
    ],
  });
}

test("normalizeSubnet normalizes IPv6 to /64 and IPv4/mapped to /32", () => {
  assert.equal(normalizeSubnet("2001:db8:abcd:1::42"), "2001:0db8:abcd:0001::/64");
  assert.equal(normalizeSubnet("2001:db8:abcd:1:ffff:ffff:ffff:ffff"), "2001:0db8:abcd:0001::/64");
  assert.equal(normalizeSubnet("203.0.113.7"), "203.0.113.7/32");
  assert.equal(normalizeSubnet("::ffff:203.0.113.7"), "203.0.113.7/32");
  assert.equal(normalizeSubnet("not-an-ip"), "invalid/0");
});

test("sanitizePath rejects traversal and encoded separators", () => {
  assert.equal(sanitizePath("/v1/batches"), "/v1/batches");
  assert.equal(sanitizePath("/v1/objects/..%2fsecret"), null);
  assert.equal(sanitizePath("/v1/objects/../etc"), null);
  assert.equal(sanitizePath("/v1/objects/abc%00def"), null);
  assert.equal(sanitizePath("/v1/objects/foo\\bar"), null);
});

test("Porte J4: salve de 1 000 requetes en 60 s depuis un seul /64 -> origine <= seuil", async () => {
  let originHits = 0;
  let clock = 1_700_000_000_000;
  const kv = makeMemoryKV({
    write_level: "L1", // L1 divise 60 par 2 -> plafond effectif 30 req/min par /64
    invites_v1: makeInvitesJson(),
  });
  const edge = createEdgeHandler({
    nowFn: () => clock,
    upstreamFetch: async () => {
      originHits += 1;
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
  });
  const env = makeEnv(kv, { SUBNET_WRITE_RPM: "60" });

  let status200 = 0;
  let status429 = 0;
  for (let i = 0; i < 1000; i += 1) {
    clock += 50; // 1 000 requetes reparties sur 50 s (< 60 s)
    // Chaque requete change le suffixe hote dans le MEME /64 IPv6
    const ip = `2001:db8:cafe:42::${(i + 1).toString(16)}`;
    const req = new Request("https://api.discoveria.ai/v1/batches", {
      method: "POST",
      headers: {
        "CF-Connecting-IP": ip,
        "Content-Type": "application/json",
        "Content-Length": "2",
        "X-DiscoverIA-Key": FOUNDER_KEY,
      },
      body: "{}",
    });
    const res = await edge.fetch(req, env);
    if (res.status === 200) {
      status200 += 1;
    } else if (res.status === 429) {
      status429 += 1;
      const body = await res.json();
      assert.equal(body.code, "R-QUOTA");
      assert.ok(Number(res.headers.get("Retry-After")) >= 1);
      // Zero IP brute dans la reponse d'erreur
      assert.equal(JSON.stringify(body).includes("2001:db8"), false);
    } else {
      assert.fail(`Unexpected status ${res.status}`);
    }
  }

  assert.equal(status200, 30);
  assert.equal(status429, 970);
  assert.equal(originHits, 30);
});

test("Porte J6: 10 000 cles inconnues reparties sur /64 distincts -> 100 % refusees au bord, 0 hit origine", async () => {
  let originHits = 0;
  const kv = makeMemoryKV({ write_level: "L0", invites_v1: makeInvitesJson() });
  const edge = createEdgeHandler({
    upstreamFetch: async () => {
      originHits += 1;
      return new Response("{}", { status: 200 });
    },
  });
  const env = makeEnv(kv);

  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";
  for (let i = 0; i < 10_000; i += 1) {
    const suffix = `${alphabet[(i >> 12) & 63]}${alphabet[(i >> 6) & 63]}${alphabet[i & 63]}`.padEnd(43, "x");
    const fakeKey = `ed25519:${suffix}`;
    const ip = `2001:db8:${((i >> 8) & 0xffff).toString(16)}:${(i & 0xff).toString(16)}::1`;
    const req = new Request("https://api.discoveria.ai/v1/batches", {
      method: "POST",
      headers: {
        "CF-Connecting-IP": ip,
        "Content-Type": "application/json",
        "Content-Length": "2",
        "X-DiscoverIA-Key": fakeKey,
      },
      body: "{}",
    });
    const res = await edge.fetch(req, env);
    assert.equal(res.status, 403);
  }
  assert.equal(originHits, 0);
});

test("Bascule globale KV L0 -> L1 -> L2 -> L3 -> L0 immediate et routes /v1/ops reservees fondateur", async () => {
  let originHits = 0;
  const kv = makeMemoryKV({ write_level: "L0", invites_v1: makeInvitesJson() });
  const edge = createEdgeHandler({
    upstreamFetch: async () => {
      originHits += 1;
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    },
  });
  const env = makeEnv(kv);

  const mkWrite = (key, ip) =>
    new Request("https://api.discoveria.ai/v1/batches", {
      method: "POST",
      headers: {
        "CF-Connecting-IP": ip,
        "Content-Type": "application/json",
        "Content-Length": "2",
        "X-DiscoverIA-Key": key,
      },
      body: "{}",
    });

  // L0 : invite et fondateur passent
  assert.equal((await edge.fetch(mkWrite(INVITED_KEY, "198.51.100.1"), env)).status, 200);
  assert.equal((await edge.fetch(mkWrite(FOUNDER_KEY, "198.51.100.2"), env)).status, 200);

  // L2 : invite bloque 503 R-WRITE-FROZEN, fondateur passe
  await kv.put("write_level", "L2");
  const rL2Inv = await edge.fetch(mkWrite(INVITED_KEY, "198.51.100.3"), env);
  assert.equal(rL2Inv.status, 503);
  assert.equal((await rL2Inv.json()).code, "R-WRITE-FROZEN");
  assert.ok(Number(rL2Inv.headers.get("Retry-After")) >= 1);
  assert.equal((await edge.fetch(mkWrite(FOUNDER_KEY, "198.51.100.4"), env)).status, 200);

  // L3 : toutes ecritures 503 R-READ-ONLY, mais lecture + voie d'essai + /v1/ops fondateur restent ouverts
  await kv.put("write_level", "L3");
  const rL3Fnd = await edge.fetch(mkWrite(FOUNDER_KEY, "198.51.100.5"), env);
  assert.equal(rL3Fnd.status, 503);
  assert.equal((await rL3Fnd.json()).code, "R-READ-ONLY");

  const rPack = await edge.fetch(new Request("https://api.discoveria.ai/v1/packs/math.number-theory/manifest.json"), env);
  assert.equal(rPack.status, 200);

  const rTrial = await edge.fetch(
    new Request("https://api.discoveria.ai/v1/impasses/check", {
      method: "POST",
      headers: { "CF-Connecting-IP": "198.51.100.6", "Content-Length": "2" },
      body: "{}",
    }),
    env
  );
  assert.equal(rTrial.status, 200);

  // /v1/ops/write-level accessible par fondateur meme en L3, refuse a l'invite
  const rOpsInv = await edge.fetch(
    new Request("https://api.discoveria.ai/v1/ops/write-level", {
      method: "POST",
      headers: { "X-DiscoverIA-Key": INVITED_KEY, "Content-Length": "14" },
      body: '{"level":"L0"}',
    }),
    env
  );
  assert.equal(rOpsInv.status, 403);
  assert.equal((await rOpsInv.json()).code, "R-FOUNDER-REQUIRED");

  const rOpsFnd = await edge.fetch(
    new Request("https://api.discoveria.ai/v1/ops/write-level", {
      method: "POST",
      headers: { "X-DiscoverIA-Key": FOUNDER_KEY, "Content-Length": "14" },
      body: '{"level":"L0"}',
    }),
    env
  );
  assert.equal(rOpsFnd.status, 200);
  assert.equal(originHits, 6);
});

test("Plafonds 4 Mio / 32 Mio, chunked interdit et repli fleet_key JSON sur /v1/batches", async () => {
  let originHits = 0;
  const kv = makeMemoryKV({ write_level: "L0", invites_v1: makeInvitesJson() });
  const edge = createEdgeHandler({
    upstreamFetch: async () => {
      originHits += 1;
      return new Response("{}", { status: 200 });
    },
  });
  const env = makeEnv(kv);

  // > 4 Mio sur /v1/batches -> 413
  const rTooBig = await edge.fetch(
    new Request("https://api.discoveria.ai/v1/batches", {
      method: "POST",
      headers: {
        "CF-Connecting-IP": "198.51.100.10",
        "Content-Length": String(MAX_BATCH_BYTES + 1),
        "X-DiscoverIA-Key": FOUNDER_KEY,
      },
      body: "{}",
    }),
    env
  );
  assert.equal(rTooBig.status, 413);

  // > 32 Mio sur PUT blob -> 413
  const rBlobBig = await edge.fetch(
    new Request("https://api.discoveria.ai/v1/blobs/sha256/" + "0".repeat(64), {
      method: "PUT",
      headers: {
        "CF-Connecting-IP": "198.51.100.11",
        "Content-Length": String(MAX_BLOB_BYTES + 1),
        "X-DiscoverIA-Key": FOUNDER_KEY,
      },
      body: "x",
    }),
    env
  );
  assert.equal(rBlobBig.status, 413);

  // Transfer-Encoding chunked -> 411
  const rChunked = await edge.fetch(
    new Request("https://api.discoveria.ai/v1/batches", {
      method: "POST",
      headers: {
        "CF-Connecting-IP": "198.51.100.12",
        "Transfer-Encoding": "chunked",
        "X-DiscoverIA-Key": FOUNDER_KEY,
      },
      body: "{}",
    }),
    env
  );
  assert.equal(rChunked.status, 411);

  // Sans en-tete X-DiscoverIA-Key : repli sur fleet_key dans le JSON
  const okBody = JSON.stringify({ fleet_key: INVITED_KEY, items: [] });
  const rFallbackOk = await edge.fetch(
    new Request("https://api.discoveria.ai/v1/batches", {
      method: "POST",
      headers: { "CF-Connecting-IP": "198.51.100.13", "Content-Length": String(okBody.length) },
      body: okBody,
    }),
    env
  );
  assert.equal(rFallbackOk.status, 200);

  const badBody = JSON.stringify({ fleet_key: UNKNOWN_KEY, items: [] });
  const rFallbackDeny = await edge.fetch(
    new Request("https://api.discoveria.ai/v1/batches", {
      method: "POST",
      headers: { "CF-Connecting-IP": "198.51.100.14", "Content-Length": String(badBody.length) },
      body: badBody,
    }),
    env
  );
  assert.equal(rFallbackDeny.status, 403);
  assert.equal(originHits, 1);
});

test("Limite par cle invitee divisee par 2 en L1 (20 rpm -> 10 rpm)", async () => {
  let originHits = 0;
  const kv = makeMemoryKV({ write_level: "L1", invites_v1: makeInvitesJson() });
  const edge = createEdgeHandler({
    upstreamFetch: async () => {
      originHits += 1;
      return new Response("{}", { status: 200 });
    },
  });
  const env = makeEnv(kv, { SUBNET_WRITE_RPM: "500" });

  let okCount = 0;
  let denyCount = 0;
  for (let i = 0; i < 15; i += 1) {
    // Sous-reseaux differents pour isoler strictement la limite par cle (20 / 2 = 10)
    const req = new Request("https://api.discoveria.ai/v1/batches", {
      method: "POST",
      headers: {
        "CF-Connecting-IP": `203.0.113.${i + 1}`,
        "Content-Length": "2",
        "X-DiscoverIA-Key": INVITED_KEY,
      },
      body: "{}",
    });
    const res = await edge.fetch(req, env);
    if (res.status === 200) okCount += 1;
    else if (res.status === 429) denyCount += 1;
    else assert.fail(`Unexpected status ${res.status}`);
  }
  assert.equal(okCount, 10);
  assert.equal(denyCount, 5);
  assert.equal(originHits, 10);
});
