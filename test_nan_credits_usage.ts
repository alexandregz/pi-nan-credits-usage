import { test } from "node:test";
import assert from "node:assert/strict";
import { createCipheriv, createHash, randomBytes } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

import {
  decryptV10,
  readCookieValue,
  findSessionCookie,
  fetchCredits,
  formatStatus,
  formatExpiryStatus,
  formatWidget,
} from "./index.ts";

const KEY = Buffer.from("0123456789abcdef");
const HOST = ".nan.builders";

function encryptV10(key: Buffer, host: string, value: string): Buffer {
  const raw = Buffer.concat([createHash("sha256").update(host).digest(), Buffer.from(value)]);
  const pad = 16 - (raw.length % 16);
  const padded = Buffer.concat([raw, Buffer.alloc(pad, pad)]);
  const cipher = createCipheriv("aes-128-cbc", key, Buffer.alloc(16, 0x20));
  cipher.setAutoPadding(false);
  return Buffer.concat([Buffer.from("v10"), cipher.update(padded), cipher.final()]);
}

function makeCookieDb(path: string, rows: Array<[string, string, string]>) {
  mkdirSync(join(path, ".."), { recursive: true });
  const db = new DatabaseSync(path);
  db.exec(
    `CREATE TABLE cookies (creation_utc INTEGER, host_key TEXT, top_frame_site_key TEXT,
     name TEXT, value TEXT, encrypted_value BLOB, path TEXT, expires_utc INTEGER,
     is_secure INTEGER, is_httponly INTEGER, last_access_utc INTEGER, has_expires INTEGER,
     is_persistent INTEGER, priority INTEGER, samesite INTEGER, source_scheme INTEGER,
     source_port INTEGER, last_update_utc INTEGER, source_type INTEGER,
     has_cross_site_ancestor INTEGER)`
  );
  for (const [host, name, value] of rows) {
    db.prepare(
      `INSERT INTO cookies (host_key, name, value, encrypted_value, path, last_access_utc)
       VALUES (?, ?, ?, ?, '/', 1)`
    ).run(host, name, "", encryptV10(KEY, host, value));
  }
  db.close();
}

const SAMPLE = {
  enabled: true,
  tier: "packs",
  packCredits: 79.6,
  packExpiresAt: "2027-06-08T17:46:15Z",
  cacheSavedCredits: 977.5,
  cacheSavedSince: "2026-12-08T18:00:00Z",
  models: [
    {
      model: "deepseek-v4-flash",
      displayName: "DeepSeek V4-Flash (4.1-1214 version)",
      creditsThisMonth: 112.4,
      tokensThisMonth: 100_500_000,
    },
  ],
};

test("decryptV10 strips the domain hash after AES-128-CBC", () => {
  const enc = encryptV10(KEY, HOST, "token-value");
  assert.equal(decryptV10(enc, HOST, KEY), "token-value");
});

test("readCookieValue returns an unencrypted value as is", () => {
  assert.equal(readCookieValue(Buffer.alloc(0), "plain", HOST, KEY), "plain");
});

test("findSessionCookie picks nan_session for nan.builders", () => {
  const dir = mkdtempSync(join(tmpdir(), "nan-chrome-"));
  try {
    makeCookieDb(join(dir, "Default", "Cookies"), [
      ["other.example", "nan_session", "nope"],
      [HOST, "nan_session", "tok"],
    ]);
    assert.equal(findSessionCookie(dir, KEY), "tok");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("findSessionCookie throws when no profile has the cookie", () => {
  const dir = mkdtempSync(join(tmpdir(), "nan-chrome-"));
  try {
    assert.throws(() => findSessionCookie(dir, KEY), /nan_session/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("formatStatus shows credits left and used", () => {
  const out = formatStatus(SAMPLE);
  assert.match(out, /79\.6/);
  assert.match(out, /112\.4/);
  assert.match(out, /left/);
});

test("formatExpiryStatus shows when the credit tokens expire", () => {
  assert.equal(formatExpiryStatus(SAMPLE), "NaN credits expire 2027-06-08");
  assert.equal(formatExpiryStatus({ enabled: true }), undefined);
});

test("formatWidget shows balance expiry cache and per-model usage", () => {
  const out = formatWidget(SAMPLE).join("\n");
  assert.match(out, /79\.6 credits left/);
  assert.match(out, /expires 2027-06-08/);
  assert.match(out, /977\.5/);
  assert.match(out, /DeepSeek V4-Flash \(4\.1-1214 version\)/);
  assert.match(out, /112\.4 credits/);
  assert.match(out, /100\.5M tokens/);
});

test("fetchCredits maps HTTP 401 to a session error", async () => {
  const fetchImpl = async () =>
    new Response('{"error":"unauthorized"}', { status: 401 });
  await assert.rejects(() => fetchCredits("expired", { fetchImpl }), /401/);
});

test("fetchCredits sends the cookie and a browser User-Agent", async () => {
  let seen;
  const fetchImpl = async (url, init) => {
    seen = { url, init };
    return new Response(JSON.stringify({ enabled: true }), { status: 200 });
  };
  const data = await fetchCredits("good", { fetchImpl });
  assert.deepEqual(data, { enabled: true });
  assert.equal(seen.init.headers.Cookie, "nan_session=good");
  assert.match(seen.init.headers["User-Agent"], /Chrome/);
  assert.equal(seen.url, "https://cloud-api.nan.builders/api/usage/credits");
});
