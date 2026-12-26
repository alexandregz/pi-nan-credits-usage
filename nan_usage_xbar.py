#!/opt/homebrew/bin/python3
# <xbar.title>NaN Credits</xbar.title>
# <xbar.version>v0.2</xbar.version>
# <xbar.desc>Show nan.builders credit usage in the macOS menu bar.</xbar.desc>
# <xbar.dependencies>python3</xbar.dependencies>
"""xbar plugin: nan.builders credit usage in the macOS menu bar.

The menu bar title shows '<credits> credits left (exp. <date>)'; clicking it
lists the rest (balance, expiry, usage per model, cache savings).
The public NaN API keys (sk-...) are rejected for usage endpoints; the
dashboard instead uses the `nan_session` JWT cookie from a logged-in browser
session against https://cloud-api.nan.builders.
"""
import argparse
import glob
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import urllib.error
import urllib.request

CHROME_DIR = os.path.expanduser("~/Library/Application Support/Google/Chrome")
API_BASE = "https://cloud-api.nan.builders"
COOKIE_NAME = "nan_session"
KEYCHAIN_SERVICE = "Chrome Safe Storage"
PBKDF2_ITERATIONS = 1003
BROWSER_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
)


class SessionError(RuntimeError):
    """The NaN API or the local session cookie is unusable."""


def chrome_safe_storage_password() -> str:
    out = subprocess.check_output(
        ["security", "find-generic-password", "-w", "-s", KEYCHAIN_SERVICE],
        text=True,
    )
    return out.strip()


def chrome_cookie_key() -> bytes:
    pw = chrome_safe_storage_password()
    return hashlib.pbkdf2_hmac("sha1", pw.encode(), b"saltysalt", PBKDF2_ITERATIONS, 16)


def decrypt_v10(encrypted: bytes, host_key: str, key: bytes) -> str:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    if encrypted[:3] != b"v10":
        raise SessionError(f"unsupported Chrome cookie encryption prefix: {encrypted[:3]!r}")
    decryptor = Cipher(algorithms.AES(key), modes.CBC(b" " * 16)).decryptor()
    plain = decryptor.update(encrypted[3:]) + decryptor.finalize()
    pad = plain[-1]
    plain = plain[:-pad]
    host_hash = hashlib.sha256(host_key.encode()).digest()
    if plain[:32] == host_hash:
        plain = plain[32:]
    return plain.decode()


def read_cookie_value(encrypted: bytes, plain: str, host_key: str, key: bytes) -> str:
    if plain:
        return plain
    return decrypt_v10(encrypted, host_key, key)


def iter_cookie_dbs(chrome_dir: str):
    yield os.path.join(chrome_dir, "Default", "Cookies")
    for path in sorted(glob.glob(os.path.join(chrome_dir, "Profile *", "Cookies"))):
        yield path


def find_session_cookie(chrome_dir: str, key: bytes | None = None) -> str:
    if key is None:
        key = chrome_cookie_key()
    for db_path in iter_cookie_dbs(chrome_dir):
        if not os.path.exists(db_path):
            continue
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            row = con.execute(
                "SELECT host_key, value, encrypted_value FROM cookies "
                "WHERE name = ? AND host_key LIKE '%nan.builders' "
                "ORDER BY last_access_utc DESC LIMIT 1",
                (COOKIE_NAME,),
            ).fetchone()
        finally:
            con.close()
        if row:
            host_key, plain, encrypted = row
            return read_cookie_value(encrypted or b"", plain or "", host_key, key)
    raise LookupError(
        f"no {COOKIE_NAME} cookie found in Chrome profiles under {chrome_dir}; "
        "log in at https://cloud.nan.builders/dashboard first"
    )


def fetch_credits(cookie: str, base_url: str = API_BASE, opener=urllib.request.urlopen) -> dict:
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/usage/credits",
        headers={
            "Cookie": f"{COOKIE_NAME}={cookie}",
            "Accept": "application/json",
            "User-Agent": BROWSER_UA,
        },
    )
    try:
        with opener(req) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as err:
        raise SessionError(
            f"NaN API rejected the session (HTTP {err.code}); "
            "log in again at https://cloud.nan.builders/dashboard"
        ) from err
    except urllib.error.URLError as err:
        raise SessionError(f"cannot reach NaN API: {err.reason}") from err


def fmt_tokens(tokens: float | None) -> str:
    if tokens is None:
        return "?"
    if tokens >= 1_000_000:
        return f"{tokens / 1_000_000:.1f}M tokens"
    return f"{int(tokens)} tokens"


def format_summary(data: dict) -> str:
    lines = ["NaN credits"]
    if "packCredits" in data:
        expires = (data.get("packExpiresAt") or "")[:10]
        suffix = f" (expires {expires})" if expires else ""
        lines.append(f"  Balance: {data['packCredits']} credits left{suffix}")
    used = data.get("usedCredits")
    if used:
        lines.append(f"  Monthly allowance used: {used} credits")
    if data.get("cacheSavedCredits"):
        lines.append(
            f"  Cache saved: {data['cacheSavedCredits']:.1f} credits "
            f"since {(data.get('cacheSavedSince') or '')[:10]}"
        )
    models = [m for m in data.get("models", []) if m.get("creditsThisMonth")]
    if models:
        lines.append("  Used this period:")
        for m in models:
            lines.append(
                f"    {m['displayName']}: {m['creditsThisMonth']} credits · "
                f"{fmt_tokens(m.get('tokensThisMonth'))}"
            )
    return "\n".join(lines)


TEMPLATE_ICON_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAABUAAAAUCAYAAABiS3YzAAABdklEQVR42pWTvS4FYRCGn909x09x"
    "KEQkCtehVigVCpVSoTqNOI1SwkVIXIBKoqBwBVTuQCTCiSA0R87PrsI7yfjy7fpMMpn9sjPv/L0D"
    "P5IBBdAGboEKmMg26UT6AnQcFgAt2WM5jxMAK2Aku6/4guBj3QGWCYCW+FLxua8yBxaAR4Gltl2q"
    "7WWB5QRyJuehnMs/qrXEm4pvO+AMoNcQXDbM8ZQaaQFd4EOONpNKs+5EYsxnFlhxXdm/rwyYA2YE"
    "RDD0Q2BH7RaRBAMBZrI58N4CPqUxGbvKQ6lUbShdK9mrcXYj4Qis9aHeR7HKrO0loJ9IMePrdXBI"
    "v0ABLtymm+hlCR+AxRhfbRG9RHqVqnIErIZnGtLkDngGnjSCPvDWwNfdura9TIufpvM643M3QwM8"
    "SQGkgewHAhrI3gBTajmLLSYECSmW6UDszl+BLUelKjzTGKnDt990AWwD94of11HoP6PYA67qAKm5"
    "51jiElhz264FBPgGODDACa1VjrMAAAAASUVORK5CYII="
)


def fmt_credits(value: float) -> str:
    return f"{value:g}"


def format_xbar(data: dict) -> list[str]:
    credits = data.get("packCredits")
    expires = (data.get("packExpiresAt") or "")[:10]
    if credits is None:
        title = "NaN: ?"
    else:
        title = f"{fmt_credits(credits)} credits"
        if expires:
            title += f" (exp. {expires})"
    lines = [
        f"{title} | templateImage={TEMPLATE_ICON_B64}",
        f"{title} | href=https://cloud.nan.builders/dashboard",
        "---",
        "NaN credits",
    ]
    if credits is not None:
        balance = f"  Balance: {fmt_credits(credits)} credits left"
        if expires:
            balance += f" (expires {expires})"
        lines.append(balance)
    if data.get("cacheSavedCredits"):
        lines.append(
            f"  Cache saved: {data['cacheSavedCredits']:.1f} credits "
            f"since {(data.get('cacheSavedSince') or '')[:10]}"
        )
    models = [m for m in data.get("models", []) if m.get("creditsThisMonth")]
    if models:
        lines.append("  Used this period:")
        for m in models:
            lines.append(
                f"    {m['displayName']}: {m['creditsThisMonth']} credits · "
                f"{fmt_tokens(m.get('tokensThisMonth'))}"
            )
    lines += [
        "---",
        "Open Dashboard | href=https://cloud.nan.builders/dashboard",
    ]
    return lines


def format_xbar_error(message: str) -> list[str]:
    return [
        "NaN: ?",
        "NaN: ? | href=https://cloud.nan.builders/dashboard",
        "---",
        message,
    ]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Show nan.builders credit usage via the Chrome session cookie."
    )
    parser.add_argument("--json", action="store_true", help="print the raw API JSON")
    parser.add_argument("--cookie", help="nan_session cookie value (skips Chrome lookup)")
    parser.add_argument("--chrome-dir", default=CHROME_DIR, help="Chrome user data directory")
    parser.add_argument("--base-url", default=API_BASE, help="NaN cloud API base URL")
    args = parser.parse_args(argv)

    try:
        cookie = args.cookie or find_session_cookie(args.chrome_dir)
        data = fetch_credits(cookie, base_url=args.base_url)
    except (LookupError, SessionError, subprocess.CalledProcessError) as err:
        print("\n".join(format_xbar_error(str(err))))
        return 0

    if args.json:
        print(json.dumps(data, indent=2))
    else:
        print("\n".join(format_xbar(data)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
