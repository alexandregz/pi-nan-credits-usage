import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { execFileSync } from "node:child_process";
import { createDecipheriv, createHash, pbkdf2Sync } from "node:crypto";
import { existsSync, readdirSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";

export const CHROME_DIR = join(homedir(), "Library/Application Support/Google/Chrome");
export const API_BASE = "https://cloud-api.nan.builders";
export const COOKIE_NAME = "nan_session";
export const BROWSER_UA =
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";

const KEYCHAIN_SERVICE = "Chrome Safe Storage";
const PBKDF2_ITERATIONS = 1003;
const STATUS_ID = "nan-credits";
const STATUS_EXPIRY_ID = "nan-credits-expiry";
const WIDGET_ID = "nan-credits-panel";
const REFRESH_MS = 30_000;

export class SessionError extends Error {}

export interface CreditsModel {
  model: string;
  displayName: string;
  creditsThisMonth?: number;
  tokensThisMonth?: number;
}

export interface CreditsData {
  enabled?: boolean;
  tier?: string;
  packCredits?: number;
  packExpiresAt?: string;
  usedCredits?: number;
  cacheSavedCredits?: number;
  cacheSavedSince?: string;
  models?: CreditsModel[];
}

export function chromeCookieKey(): Buffer {
  const password = execFileSync(
    "security",
    ["find-generic-password", "-w", "-s", KEYCHAIN_SERVICE],
    { encoding: "utf8" }
  ).trim();
  return pbkdf2Sync(password, "saltysalt", PBKDF2_ITERATIONS, 16, "sha1");
}

export function decryptV10(encrypted: Buffer, hostKey: string, key: Buffer): string {
  if (encrypted.subarray(0, 3).toString() !== "v10") {
    throw new SessionError("unsupported Chrome cookie encryption prefix");
  }
  const decipher = createDecipheriv("aes-128-cbc", key, Buffer.alloc(16, 0x20));
  decipher.setAutoPadding(false);
  const plain = Buffer.concat([decipher.update(encrypted.subarray(3)), decipher.final()]);
  const pad = plain[plain.length - 1];
  const unpadded = pad >= 1 && pad <= 16 ? plain.subarray(0, plain.length - pad) : plain;
  const hostHash = createHash("sha256").update(hostKey).digest();
  const value = unpadded.subarray(0, 32).equals(hostHash) ? unpadded.subarray(32) : unpadded;
  return value.toString("utf8");
}

export function readCookieValue(
  encrypted: Uint8Array | undefined,
  plain: string,
  hostKey: string,
  key: Buffer
): string {
  if (plain) return plain;
  if (!encrypted || encrypted.length === 0) {
    throw new SessionError(`empty ${COOKIE_NAME} cookie`);
  }
  return decryptV10(Buffer.from(encrypted), hostKey, key);
}

function cookieDbPaths(chromeDir: string): string[] {
  const paths = [join(chromeDir, "Default", "Cookies")];
  try {
    for (const name of readdirSync(chromeDir)) {
      if (name.startsWith("Profile ")) {
        paths.push(join(chromeDir, name, "Cookies"));
      }
    }
  } catch {
    // chrome dir may not exist; the Default path still reports cleanly below
  }
  return paths;
}

export function findSessionCookie(chromeDir: string = CHROME_DIR, key?: Buffer): string {
  const cookieKey = key ?? chromeCookieKey();
  for (const dbPath of cookieDbPaths(chromeDir)) {
    if (!existsSync(dbPath)) continue;
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      const row = db
        .prepare(
          `SELECT host_key, value, encrypted_value FROM cookies
           WHERE name = ? AND host_key LIKE '%nan.builders'
           ORDER BY last_access_utc DESC LIMIT 1`
        )
        .get(COOKIE_NAME) as
        | { host_key: string; value: string; encrypted_value?: Uint8Array }
        | undefined;
      if (row) {
        return readCookieValue(row.encrypted_value, row.value ?? "", row.host_key, cookieKey);
      }
    } finally {
      db.close();
    }
  }
  throw new SessionError(
    `no ${COOKIE_NAME} cookie found in Chrome profiles; log in at https://cloud.nan.builders/dashboard`
  );
}

export async function fetchCredits(
  cookie: string,
  options: { fetchImpl?: typeof fetch; baseUrl?: string } = {}
): Promise<CreditsData> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const baseUrl = (options.baseUrl ?? API_BASE).replace(/\/$/, "");
  let res: Response;
  try {
    res = await fetchImpl(`${baseUrl}/api/usage/credits`, {
      headers: {
        Cookie: `${COOKIE_NAME}=${cookie}`,
        Accept: "application/json",
        "User-Agent": BROWSER_UA,
      },
    });
  } catch (err) {
    throw new SessionError(`cannot reach NaN API: ${err instanceof Error ? err.message : String(err)}`);
  }
  if (!res.ok) {
    throw new SessionError(
      `NaN API rejected the session (HTTP ${res.status}); log in again at https://cloud.nan.builders/dashboard`
    );
  }
  return (await res.json()) as CreditsData;
}

function sumModelCredits(data: CreditsData): number {
  return (data.models ?? []).reduce((total, m) => total + (m.creditsThisMonth ?? 0), 0);
}

function fmtTokens(tokens: number | undefined): string {
  if (tokens === undefined) return "? tokens";
  if (tokens >= 1_000_000) return `${(tokens / 1_000_000).toFixed(1)}M tokens`;
  return `${Math.round(tokens)} tokens`;
}

export function formatStatus(data: CreditsData): string {
  const parts: string[] = [];
  if (data.packCredits !== undefined) parts.push(`${data.packCredits} credits left`);
  const used = sumModelCredits(data);
  if (used > 0) parts.push(`${used.toFixed(1)} used`);
  if (parts.length === 0) parts.push("no credit data");
  return `NaN: ${parts.join(" · ")}`;
}

export function formatExpiryStatus(data: CreditsData): string | undefined {
  const expires = (data.packExpiresAt ?? "").slice(0, 10);
  return expires ? `NaN credits expire ${expires}` : undefined;
}

export function formatWidget(data: CreditsData): string[] {
  const lines: string[] = [];
  const expires = (data.packExpiresAt ?? "").slice(0, 10);
  const balance = data.packCredits !== undefined ? `${data.packCredits} credits left` : "balance unknown";
  lines.push(`NaN credits — ${balance}${expires ? ` (expires ${expires})` : ""}`);
  if (data.cacheSavedCredits) {
    lines.push(
      `  Cache saved: ${data.cacheSavedCredits.toFixed(1)} credits since ${(data.cacheSavedSince ?? "").slice(0, 10)}`
    );
  }
  for (const m of data.models ?? []) {
    if (!m.creditsThisMonth) continue;
    lines.push(`  ${m.displayName}: ${m.creditsThisMonth} credits · ${fmtTokens(m.tokensThisMonth)}`);
  }
  return lines;
}

export default function nanCreditsUsage(pi: ExtensionAPI) {
  let timer: ReturnType<typeof setInterval> | undefined;
  let widgetVisible = false;
  let current: CreditsData | undefined;
  let lastError: string | undefined;

  function shortError(message: string): string {
    return message.length > 72 ? `${message.slice(0, 69)}…` : message;
  }

  function render(ctx: ExtensionContext) {
    if (!ctx.hasUI) return;
    if (lastError) {
      ctx.ui.setStatus(STATUS_ID, `NaN: ${shortError(lastError)}`);
      ctx.ui.setStatus(STATUS_EXPIRY_ID, undefined);
      if (widgetVisible) ctx.ui.setWidget(WIDGET_ID, [`NaN credits — ${lastError}`]);
      return;
    }
    if (current) {
      ctx.ui.setStatus(STATUS_ID, formatStatus(current));
      ctx.ui.setStatus(STATUS_EXPIRY_ID, formatExpiryStatus(current));
      if (widgetVisible) ctx.ui.setWidget(WIDGET_ID, formatWidget(current));
    }
  }

  async function refresh(ctx: ExtensionContext) {
    try {
      const cookie = findSessionCookie();
      current = await fetchCredits(cookie);
      lastError = undefined;
    } catch (err) {
      lastError = err instanceof Error ? err.message : String(err);
    }
    render(ctx);
  }

  function stopTimer() {
    if (timer !== undefined) {
      clearInterval(timer);
      timer = undefined;
    }
  }

  pi.on("session_start", async (_event, ctx) => {
    stopTimer();
    await refresh(ctx);
    timer = setInterval(() => {
      void refresh(ctx);
    }, REFRESH_MS);
    timer.unref?.();
  });

  pi.on("agent_end", async (_event, ctx) => {
    await refresh(ctx);
  });

  pi.on("session_shutdown", async (_event, ctx) => {
    stopTimer();
    widgetVisible = false;
    if (ctx.hasUI) {
      ctx.ui.setWidget(WIDGET_ID, undefined);
      ctx.ui.setStatus(STATUS_ID, undefined);
      ctx.ui.setStatus(STATUS_EXPIRY_ID, undefined);
    }
  });

  pi.registerCommand("nan-credits", {
    description: "Show NaN credits usage (args: hide to close the panel)",
    handler: async (args, ctx) => {
      const arg = args.trim().toLowerCase();
      if (arg === "hide") {
        widgetVisible = false;
        ctx.ui.setWidget(WIDGET_ID, undefined);
        return;
      }
      await refresh(ctx);
      if (lastError) {
        ctx.ui.notify(`NaN credits: ${lastError}`, "error");
        return;
      }
      widgetVisible = true;
      if (current) ctx.ui.setWidget(WIDGET_ID, formatWidget(current));
    },
  });
}
