# pi-nan-credits-usage

Shows nan.builders (`cloud.nan.builders`) credit usage from the terminal using
the browser session cookie instead of an API key.

The public NaN API key (`sk-...`) is rejected by the usage endpoints
(`403 invalid_api_key`). The dashboard authenticates with the `nan_session`
JWT cookie issued at login and calls `https://cloud-api.nan.builders`, so this
tool reads that cookie from your local Chrome profile.

## Usage

```bash
python3 nan_usage.py
python3 nan_usage.py --json
python3 nan_usage.py --cookie <nan_session value>   # skip Chrome lookup
python3 nan_usage.py --chrome-dir /path/to/Chrome --base-url https://cloud-api.nan.builders
```

Example output:

```
NaN credits
  Balance: 80 credits left (expires 2027-06-08)
  Cache saved: 973.8 credits since 2026-12-08
  Used this period:
    DeepSeek V4-Flash (4.1-1214 version): 112 credits · 100.1M tokens
```

## How it works

1. Reads `Default/Cookies` (and `Profile */Cookies`) from Chrome's user data
   directory, read-only, looking for the `nan_session` cookie for
   `.nan.builders`.
2. Decrypts Chrome's `v10` cookie value: AES-128-CBC with a key derived from
   the macOS Keychain item `Chrome Safe Storage` (PBKDF2-HMAC-SHA1, 1003
   iterations, salt `saltysalt`, IV = 16 spaces), then strips the leading
   SHA-256 of the cookie host.
3. `GET https://cloud-api.nan.builders/api/usage/credits` with
   `Cookie: nan_session=...` and a browser User-Agent (Cloudflare blocks
   non-browser clients with error 1010).

The cookie is never printed or stored.

## Pi extension (live status)

The npm package `pi-nan-credits-usage` is a Pi extension that polls the same
API and shows the balance in the TUI:

- status line: `NaN: 77.3 credits left · 114.7 used` (refreshed on session
  start, every 30 s, and after each agent run)
- second status line in the INTEGRATIONS section: `NaN credits expire 2027-06-08`
- `/nan-credits` opens a panel with balance, expiry, cache savings and
  per-model usage; `/nan-credits hide` closes it
- errors (missing cookie, expired session) are shown in the status line
  instead of crashing the extension

### Install into Pi

From npm (after publishing):

```bash
pi install npm:pi-nan-credits-usage
```

From this checkout:

```bash
pi install ./                 # adds the local package to ~/.pi/agent/settings.json
# or try it for one run:
pi -e ./index.ts
```

The extension reads Chrome's cookie database per refresh (same decryption as
the Python tool) with `node:sqlite` and `node:crypto`.

### Extension tests

```bash
node --test test_nan_credits_usage.ts
```

## Requirements

- macOS with Chrome logged in at <https://cloud.nan.builders/dashboard>
- Python 3.10+ and the `cryptography` package for `nan_usage.py`
- Node 22.5+ (for `node:sqlite`) to run the Pi extension

## xbar plugin (macOS menu bar)

`nan_usage_xbar.py` is an [xbar](https://xbarapp.com) plugin: the menu bar
shows the icon and `69.7 credits (exp. 2027-06-08)` and clicking it lists
balance, expiry, usage per model, cache savings and an Open Dashboard link.

![xbar plugin in the macOS menu bar](xbar.png)

```bash
ln -s "$PWD/nan_usage_xbar.py" \
      "$HOME/Library/Application Support/xbar/plugins/nan_usage_xbar.1m.py"
```

The `1m` in the filename sets the refresh interval (xbar requires an interval
suffix); `--json` prints the raw API payload.

## Files

- `index.ts` — Pi extension entry (`pi.extensions: ["./index.ts"]`): status
  line, `/nan-credits` command, 30 s polling.
- `nan_usage.py` — standalone Python CLI with the same logic.
- `nan_usage_xbar.py` — xbar plugin for the macOS menu bar.
- `test_nan_credits_usage.ts`, `test_nan_usage.py` — tests.

## Notes

- Cloudflare rejects requests without a browser-like User-Agent (HTTP 403,
  Error 1010). The script sends a desktop Chrome User-Agent.
- If the cookie expires or you log out, the API answers HTTP 401 and the
  script exits 1; log in again in Chrome and rerun.
- Chrome must be running or have flushed its cookie database recently for the
  lookup to see a fresh cookie.

## Tests

```bash
python3 -m unittest test_nan_usage -v
```
