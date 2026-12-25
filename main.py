import base64
import hmac
import json
import os
import sqlite3
import struct
import time
import zlib
from html import escape as html_escape
from typing import List, Optional
from urllib.parse import parse_qs
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from pydantic import BaseModel

app = FastAPI(title="Hermes Kanban Viewer", version="1.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

BOARDS_DIR = os.getenv("BOARDS_DIR", "/home/hermes/.hermes/kanban/boards")
AUTH_USER = os.getenv("KANBAN_USER", "hermes")
AUTH_PASS = os.getenv("KANBAN_PASSWORD", "")
SESSION_HOURS = float(os.getenv("KANBAN_SESSION_HOURS", "8"))
COOKIE_NAME = "kanban_session"
# ponytail: session signing key derived from the password — no new secret to manage
SESSION_KEY = hmac.new((AUTH_PASS or "").encode(), b"kanban-session-v1", "sha256").digest()


def _sign_session(exp: int) -> str:
    return f"{exp}.{hmac.new(SESSION_KEY, str(exp).encode(), 'sha256').hexdigest()[:32]}"


def _session_ok(cookie_header: str) -> bool:
    for part in cookie_header.split(";"):
        name, _, value = part.strip().partition("=")
        if name != COOKIE_NAME:
            continue
        exp_s, _, sig = value.partition(".")
        if not exp_s.isdigit() or not sig:
            return False
        if not hmac.compare_digest(sig, _sign_session(int(exp_s)).split(".")[1]):
            return False
        return int(exp_s) > int(time.time())
    return False


# ponytail: HTTP Basic over stdlib hmac; session cookie extends login to KANBAN_SESSION_HOURS
# ponytail: PWA assets are non-secret; allowlisted so browser install/SW fetches work pre-auth
PWA_PATHS = {"/healthz", "/manifest.webmanifest", "/sw.js", "/icon-192.png", "/icon-512.png", "/apple-touch-icon.png", "/login"}

# ponytail: minimal inline login form so a wrong password shows feedback instead of
# the browser's silent re-prompt (native Basic auth never reports failure)
LOGIN_PAGE = """<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#0053fd" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#0d1117" media="(prefers-color-scheme: dark)">
<title>Hermes Kanban — sign in</title>
<style>
  :root {{ color-scheme: light dark; --accent: #0053fd; }}
  @media (prefers-color-scheme: dark) {{ :root {{ --accent: #4a84fe; }} }}
  body {{ margin: 0; min-height: 100dvh; display: grid; place-items: center; font: 14px/1.5 -apple-system, system-ui, sans-serif;
    background: light-dark(#f6f8fa, #0d1117); color: light-dark(#1f2328, #e6edf3); }}
  form {{ width: min(320px, 88vw); display: grid; gap: 10px; padding: 24px; border-radius: 12px;
    background: light-dark(#fff, #161b22); border: 1px solid light-dark(#d0d7de, #30363d); }}
  h1 {{ font-size: 16px; margin: 0 0 4px; }}
  input {{ padding: 9px 11px; border-radius: 8px; border: 1px solid light-dark(#d0d7de, #30363d);
    background: light-dark(#fff, #0d1117); color: inherit; font: inherit; }}
  button {{ padding: 10px; border: 0; border-radius: 8px; background: var(--accent); color: #fff; font: inherit; font-weight: 600; cursor: pointer; }}
  .err {{ color: light-dark(#b42318, #ff7b72); font-size: 13px; margin: 0; }}
</style></head><body>
<form method="post" action="/login">
  <h1>🐴 Hermes Kanban</h1>
  <input name="username" autocomplete="username" placeholder="Username" value="{user}" autofocus required>
  <input name="password" type="password" autocomplete="current-password" placeholder="Password" required>
  {error}
  <button type="submit">Sign in</button>
</form></body></html>"""


def _creds_ok(user: str, pw: str) -> bool:
    return hmac.compare_digest(user, AUTH_USER) and hmac.compare_digest(pw, AUTH_PASS)


def _login_page(error: str = "", user: str = "", status: int = 401) -> HTMLResponse:
    html = LOGIN_PAGE.format(user=html_escape(user, quote=True),
                             error=f'<p class="err">{html_escape(error)}</p>' if error else "")
    return HTMLResponse(html, status_code=status)


@app.middleware("http")
async def basic_auth(request, call_next):
    if request.url.path in PWA_PATHS:
        return await call_next(request)
    if not AUTH_PASS:
        return JSONResponse({"detail": "KANBAN_PASSWORD not configured"}, status_code=503)
    ok = _session_ok(request.headers.get("cookie", ""))
    header = request.headers.get("authorization", "")
    just_authed = False
    bad_basic = False
    if not ok and header.lower().startswith("basic "):
        try:
            user, _, pw = base64.b64decode(header[6:].strip()).decode().partition(":")
            ok = _creds_ok(user, pw)
            just_authed = ok
            bad_basic = not ok
        except Exception:
            ok = False
            bad_basic = True
    if not ok:
        # API clients (and anything non-navigational) get JSON; browsers get a form
        # that reports bad credentials instead of looping the native Basic prompt.
        if request.url.path.startswith("/api/") or request.method != "GET":
            return JSONResponse(
                {"detail": "Unauthorized"},
                status_code=401,
                headers={"WWW-Authenticate": 'Basic realm="Hermes Kanban"'},
            )
        return _login_page("Invalid username or password." if bad_basic else "")
    response = await call_next(request)
    if just_authed:
        exp = int(time.time()) + int(SESSION_HOURS * 3600)
        response.set_cookie(
            COOKIE_NAME, _sign_session(exp),
            max_age=int(SESSION_HOURS * 3600), httponly=True, samesite="lax",
            path="/", secure=request.url.scheme == "https",
        )
    return response


@app.post("/login")
async def login(request: Request):
    if not AUTH_PASS:
        return JSONResponse({"detail": "KANBAN_PASSWORD not configured"}, status_code=503)
    body = (await request.body()).decode("utf-8", "replace")
    fields = parse_qs(body)
    user = (fields.get("username") or [""])[0]
    pw = (fields.get("password") or [""])[0]
    if not _creds_ok(user, pw):
        return _login_page("Invalid username or password.", user=user)
    exp = int(time.time()) + int(SESSION_HOURS * 3600)
    resp = RedirectResponse("/", status_code=303)
    resp.set_cookie(
        COOKIE_NAME, _sign_session(exp),
        max_age=int(SESSION_HOURS * 3600), httponly=True, samesite="lax",
        path="/", secure=request.url.scheme == "https",
    )
    return resp



@app.get("/healthz")
def healthz():
    return {"status": "healthy"}


def get_board_path(board_name: str) -> str:
    safe_name = os.path.basename(board_name)
    path = os.path.join(BOARDS_DIR, safe_name, "kanban.db")
    if not os.path.exists(path):
        raise HTTPException(status_code=404, detail=f"Board '{safe_name}' not found")
    return path


class Task(BaseModel):
    id: str
    title: str
    body: Optional[str] = None
    assignee: Optional[str] = None
    status: str
    priority: int = 0
    created_at: Optional[str] = None
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    block_kind: Optional[str] = None
    last_failure_error: Optional[str] = None


@app.get("/api/boards")
def list_boards():
    try:
        if not os.path.exists(BOARDS_DIR):
            return []
        boards = []
        for entry in os.listdir(BOARDS_DIR):
            board_path = os.path.join(BOARDS_DIR, entry)
            if os.path.isdir(board_path) and os.path.exists(os.path.join(board_path, "kanban.db")):
                boards.append(entry)
        return sorted(boards)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/boards/{board_name}/tasks")
def get_board_tasks(board_name: str):
    db_path = get_board_path(board_name)
    sql = "SELECT id, title, body, assignee, status, priority, created_at, started_at, completed_at, block_kind, last_failure_error FROM tasks"
    try:
        # Use URI connection with mode=ro or timeout so WAL-mode DBs can be read safely
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
        conn.row_factory = sqlite3.Row
        rows = conn.execute(sql).fetchall()
        tasks = [dict(r) for r in rows]
        conn.close()
        return tasks
    except Exception as e:
        # Fallback to standard connect if URI mode=ro fails
        try:
            conn = sqlite3.connect(db_path, timeout=5.0)
            conn.row_factory = sqlite3.Row
            rows = conn.execute(sql).fetchall()
            tasks = [dict(r) for r in rows]
            conn.close()
            return tasks
        except Exception as e2:
            raise HTTPException(status_code=500, detail=str(e2))


@app.get("/", response_class=HTMLResponse)
def index():
    return PAGE


# ponytail: icons drawn in-process (3 white bars on accent) — swap for real artwork if branding lands
def _icon(size: int) -> bytes:
    bg = bytes((0x00, 0x53, 0xfd, 255))
    fg = bytes((255, 255, 255, 255))
    pad = size * 0.25
    bar_h = max(2, int(size * 0.075))
    bars = [0.30, 0.50, 0.70]          # vertical centres
    widths = [0.30, 0.42, 0.24]        # bar widths as fraction of size
    raw = bytearray()
    for y in range(size):
        raw.append(0)
        for x in range(size):
            px = fg if any(
                abs(y - size * c) <= bar_h / 2 and pad <= x <= pad + size * w
                for c, w in zip(bars, widths)
            ) else bg
            raw += px
    def chunk(tag: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(bytes(raw), 9)) + chunk(b"IEND", b""))


ICONS = {192: _icon(192), 512: _icon(512)}


def _icon_response(size: int) -> Response:
    return Response(ICONS[size], media_type="image/png", headers={"Cache-Control": "public, max-age=86400"})


@app.get("/icon-192.png")
def icon_192():
    return _icon_response(192)


@app.get("/icon-512.png")
def icon_512():
    return _icon_response(512)


@app.get("/apple-touch-icon.png")
def apple_touch_icon():
    return _icon_response(192)


@app.get("/manifest.webmanifest")
def manifest():
    data = {
        "name": "Hermes Kanban",
        "short_name": "Kanban",
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "background_color": "#ffffff",
        "theme_color": "#0053fd",
        "icons": [
            {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
            {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"},
        ],
    }
    return Response(json.dumps(data), media_type="application/manifest+json")


SW_JS = """// ponytail: static assets cached, page cached at runtime after auth; API always live
const CACHE = 'hermes-kanban-v1';
const SHELL = ['/manifest.webmanifest', '/icon-192.png', '/icon-512.png'];
self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== CACHE).map(k => caches.delete(k)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET' || new URL(req.url).pathname.startsWith('/api/')) return;
  e.respondWith(
    fetch(req).then(res => {
      if (res.ok) { const copy = res.clone(); caches.open(CACHE).then(c => c.put(req, copy)); }
      return res;
    }).catch(() => caches.match(req))
  );
});
"""


@app.get("/sw.js")
def service_worker():
    return Response(SW_JS, media_type="application/javascript", headers={"Cache-Control": "no-cache"})


PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="theme-color" content="#0053fd" media="(prefers-color-scheme: light)">
    <meta name="theme-color" content="#0d1117" media="(prefers-color-scheme: dark)">
    <meta name="apple-mobile-web-app-capable" content="yes">
    <meta name="mobile-web-app-capable" content="yes">
    <meta name="apple-mobile-web-app-title" content="Kanban">
    <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
    <link rel="manifest" href="/manifest.webmanifest">
    <link rel="icon" href="/icon-192.png" type="image/png">
    <link rel="apple-touch-icon" href="/apple-touch-icon.png">
    <title>Hermes Kanban</title>
    <script>
        if ('serviceWorker' in navigator) {
            addEventListener('load', () => navigator.serviceWorker.register('/sw.js').catch(() => {}));
        }
    </script>
    <script src="https://unpkg.com/alpinejs@3.x.x/dist/cdn.min.js" defer></script>
    <style>
        /* Hermes desktop tokens (active preset: nous) — light + dark auto-follows OS */
        :root {
            --bg: #ffffff; --fg: #1f2328; --card: #f6f8fa; --muted: #f6f6f6;
            --muted-fg: #656d76; --popover: #ffffff; --primary: #0053fd;
            --primary-fg: #ffffff; --secondary: #deeaff; --accent: #e3edff;
            --border: #d0d7de; --ring: #0053fd; --destructive: #cf222e;
            --sidebar-bg: #f6f8fa; --sidebar-border: #d0d7de;
            --radius: 0.75rem;
            --font-sans: 'Segoe WPC', 'Segoe UI', -apple-system, BlinkMacSystemFont, 'SF Pro Text', system-ui, sans-serif, 'Apple Color Emoji', 'Segoe UI Emoji', 'Noto Color Emoji';
            --font-mono: 'JetBrains Mono', 'Cascadia Code', 'DejaVu Sans Mono', ui-monospace, Menlo, Consolas, monospace;
            color-scheme: light;
        }
        @media (prefers-color-scheme: dark) {
            :root {
                --bg: #0d1117; --fg: #e6edf3; --card: #010409; --muted: #1a1e24;
                --muted-fg: #7d8590; --popover: #161b22; --primary: #4a84fe;
                --primary-fg: #161616; --secondary: #1d2e4f; --accent: #17243a;
                --border: #30363d; --ring: #4a84fe; --destructive: #f85149;
                --sidebar-bg: #010409; --sidebar-border: #30363d;
                color-scheme: dark;
            }
        }
        * { box-sizing: border-box; }
        html, body { margin: 0; overflow-x: clip; }
        body {
            background: var(--bg); color: var(--fg); min-height: 100vh;
            font-family: var(--font-sans); font-size: 14px; line-height: 1.5;
            -webkit-font-smoothing: antialiased;
        }
        .mono { font-family: var(--font-mono); }
        [x-cloak] { display: none !important; }
        .wrap { max-width: 1700px; margin: 0 auto; padding: 0 24px; }

        header {
            position: sticky; top: 0; z-index: 30;
            background: color-mix(in srgb, var(--sidebar-bg) 88%, transparent);
            backdrop-filter: blur(10px);
            border-bottom: 1px solid var(--sidebar-border);
        }
        .bar { height: 56px; display: flex; align-items: center; justify-content: space-between; gap: 16px; }
        .brand { display: flex; align-items: center; gap: 10px; min-width: 0; }
        .logo {
            width: 28px; height: 28px; border-radius: 8px; flex: none;
            background: var(--primary); color: var(--primary-fg);
            display: grid; place-items: center;
        }
        .logo svg { width: 16px; height: 16px; }
        .name { font-weight: 600; letter-spacing: -0.01em; font-size: 15px; white-space: nowrap; }
        .live { display: flex; align-items: center; gap: 6px; font-size: 11px; color: var(--muted-fg); margin-left: 4px; }
        .live .dot { width: 6px; height: 6px; border-radius: 999px; background: var(--primary); animation: pulse 2s infinite; }
        @keyframes pulse { 50% { opacity: .35; } }

        .controls { display: flex; align-items: center; gap: 8px; }
        .tabs { display: flex; align-items: center; gap: 2px; padding: 2px; border-radius: 10px; background: var(--muted); border: 1px solid var(--border); }
        .tab {
            border: 0; background: transparent; color: var(--muted-fg); cursor: pointer;
            padding: 5px 12px; border-radius: 8px; font: inherit; font-size: 12px; font-weight: 500;
            white-space: nowrap;
        }
        .tab:hover { color: var(--fg); }
        .tab.on { background: var(--accent); color: var(--fg); box-shadow: 0 0 0 1px var(--border) inset; }
        select.board-select {
            display: none; background: var(--popover); color: var(--fg);
            border: 1px solid var(--border); border-radius: 8px; padding: 6px 10px; font: inherit; font-size: 12px;
        }
        .btn {
            display: inline-flex; align-items: center; gap: 6px; cursor: pointer;
            background: var(--card); color: var(--fg); border: 1px solid var(--border);
            border-radius: 8px; padding: 6px 12px; font: inherit; font-size: 12px; font-weight: 500;
        }
        .btn:hover { background: var(--accent); }
        .btn:focus-visible, .tab:focus-visible { outline: 2px solid var(--ring); outline-offset: 1px; }
        .btn svg { width: 14px; height: 14px; }
        .spin { animation: spin 1s linear infinite; }
        @keyframes spin { to { transform: rotate(360deg); } }

        .banner { background: color-mix(in srgb, var(--destructive) 10%, transparent); border-bottom: 1px solid color-mix(in srgb, var(--destructive) 30%, transparent); }
        .banner .wrap { padding-top: 10px; padding-bottom: 10px; display: flex; flex-wrap: wrap; align-items: center; gap: 4px 12px; }
        .banner svg { width: 16px; height: 16px; color: var(--destructive); flex: none; }
        .banner strong { font-size: 13px; font-weight: 600; color: var(--destructive); }
        .banner .ids { font-size: 11px; color: var(--muted-fg); overflow: hidden; text-overflow: ellipsis; }

        main { padding-top: 20px; padding-bottom: 40px; }
        .stats { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; margin-bottom: 20px; }
        .stat { background: var(--card); border: 1px solid var(--border); border-radius: var(--radius); padding: 10px 14px; }
        .stat .label { font-size: 11px; text-transform: uppercase; letter-spacing: .08em; color: var(--muted-fg); font-weight: 500; }
        .stat .val { font-size: 24px; font-weight: 600; font-variant-numeric: tabular-nums; margin-top: 2px; }

        .board { display: flex; gap: 14px; overflow-x: auto; padding-bottom: 16px; align-items: stretch; }
        .col {
            width: 288px; flex: none; display: flex; flex-direction: column;
            background: var(--card); border: 1px solid var(--border); border-radius: var(--radius);
            max-height: calc(100vh - 220px);
        }
        .col-head {
            display: flex; align-items: center; justify-content: space-between; gap: 8px;
            padding: 12px 14px; border-bottom: 1px solid var(--border);
        }
        .col-title { display: flex; align-items: center; gap: 8px; min-width: 0; }
        .col-title h2 { margin: 0; font-size: 11px; font-weight: 600; letter-spacing: .1em; text-transform: uppercase; color: var(--muted-fg); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        .dot { width: 6px; height: 6px; border-radius: 999px; flex: none; background: var(--muted-fg); }
        .count { font-size: 11px; font-variant-numeric: tabular-nums; padding: 1px 6px; border-radius: 6px; background: var(--muted); color: var(--muted-fg); }
        .col-body { flex: 1; overflow-y: auto; padding: 10px; display: flex; flex-direction: column; gap: 8px; }

        .card {
            background: var(--bg); border: 1px solid var(--border); border-radius: 10px;
            padding: 12px; transition: border-color .12s, background .12s;
        }
        .card:hover { border-color: var(--primary); }
        .card.blocked { border-color: color-mix(in srgb, var(--destructive) 45%, var(--border)); }
        .card.running { border-color: color-mix(in srgb, var(--primary) 45%, var(--border)); }
        .card-top { display: flex; align-items: center; justify-content: space-between; gap: 8px; margin-bottom: 6px; }
        .tid { font-size: 10px; color: var(--muted-fg); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        .chip { font-size: 10px; font-weight: 500; padding: 1px 6px; border-radius: 6px; background: var(--muted); color: var(--muted-fg); flex: none; max-width: 130px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
        .card h3 { margin: 0; font-size: 13px; font-weight: 500; line-height: 1.4; overflow-wrap: anywhere; }
        .high { display: inline-flex; align-items: center; gap: 4px; margin-top: 8px; font-size: 10px; font-weight: 600; padding: 2px 6px; border-radius: 6px; background: color-mix(in srgb, var(--destructive) 12%, transparent); color: var(--destructive); border: 1px solid color-mix(in srgb, var(--destructive) 25%, transparent); }
        .high i { width: 4px; height: 4px; border-radius: 999px; background: currentColor; }
        .block-info { margin-top: 6px; font-size: 11px; padding: 4px 8px; border-radius: 6px; background: color-mix(in srgb, var(--destructive) 8%, transparent); color: var(--destructive); border: 1px solid color-mix(in srgb, var(--destructive) 20%, transparent); }
        .err { margin-top: 6px; font-size: 11px; color: var(--muted-fg); background: var(--muted); border: 1px solid var(--border); border-radius: 6px; padding: 4px 8px; display: -webkit-box; -webkit-line-clamp: 2; -webkit-box-orient: vertical; overflow: hidden; overflow-wrap: anywhere; }
        .time { margin-top: 8px; font-size: 10px; color: var(--muted-fg); }
        .empty { text-align: center; font-size: 11px; color: var(--muted-fg); padding: 24px 0; user-select: none; }

        ::-webkit-scrollbar { height: 10px; width: 8px; }
        ::-webkit-scrollbar-thumb { background: var(--border); border-radius: 9999px; }
        ::-webkit-scrollbar-track { background: transparent; }

        @media (min-width: 640px) {
            .stats { grid-template-columns: repeat(5, minmax(0, 1fr)); }
        }
        @media (max-width: 767px) {
            .tabs { display: none; }
            select.board-select { display: block; }
            .name { font-size: 14px; }
            .wrap { padding: 0 16px; }
        }
    </style>
</head>
<body x-data="kanbanApp()" x-cloak>

    <header>
        <div class="wrap bar">
            <div class="brand">
                <div class="logo">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" d="M4 6h6M4 12h9M4 18h5"/></svg>
                </div>
                <span class="name">Hermes Kanban</span>
                <span class="live">
                    <span class="dot"></span>
                    <span x-text="lastSync ? 'synced ' + lastSync : 'live'"></span>
                </span>
            </div>

            <div class="controls">
                <nav class="tabs" aria-label="Boards">
                    <template x-for="b in boards" :key="b">
                        <button class="tab" :class="currentBoard === b ? 'on' : ''" @click="selectBoard(b)" x-text="b"></button>
                    </template>
                </nav>
                <select class="board-select" x-show="boards.length > 0" x-model="currentBoard" @change="fetchTasks()">
                    <template x-for="b in boards" :key="b">
                        <option :value="b" x-text="b"></option>
                    </template>
                </select>
                <button class="btn" @click="fetchTasks()">
                    <svg :class="loading ? 'spin' : ''" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M4 4v6h6M20 20v-6h-6M5 19a9 9 0 0 0 15-4M19 5A9 9 0 0 0 4 9"/></svg>
                    Refresh
                </button>
            </div>
        </div>
    </header>

    <template x-if="blockedTasks.length > 0">
        <div class="banner">
            <div class="wrap">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M12 9v3.5m0 3.5h.01M10.3 3.9 2.6 17.1A2 2 0 0 0 4.3 20h15.4a2 2 0 0 0 1.7-2.9L13.7 3.9a2 2 0 0 0-3.4 0Z"/></svg>
                <strong x-text="blockedTasks.length + (blockedTasks.length === 1 ? ' task blocked' : ' tasks blocked') + ' — needs attention'"></strong>
                <span class="ids mono" x-text="blockedTasks.map(t => t.id).join(' · ')"></span>
            </div>
        </div>
    </template>

    <main class="wrap">
        <div class="stats">
            <template x-for="s in stats" :key="s.label">
                <div class="stat">
                    <div class="label" x-text="s.label"></div>
                    <div class="val" :style="s.style" x-text="s.value"></div>
                </div>
            </template>
        </div>

        <div class="board">
            <template x-for="col in columns" :key="col.id">
                <section class="col">
                    <div class="col-head">
                        <div class="col-title">
                            <span class="dot" :style="'background:' + col.color"></span>
                            <h2 x-text="col.name"></h2>
                        </div>
                        <span class="count mono" x-text="getTasksByStatus(col.id).length"></span>
                    </div>
                    <div class="col-body">
                        <template x-for="t in getTasksByStatus(col.id)" :key="t.id">
                            <article class="card" :class="t.status === 'blocked' ? 'blocked' : (t.status === 'running' ? 'running' : '')">
                                <div class="card-top">
                                    <span class="tid mono" x-text="t.id"></span>
                                    <span class="chip" x-text="t.assignee || 'unassigned'"></span>
                                </div>
                                <h3 x-text="t.title"></h3>
                                <template x-if="t.priority >= 100">
                                    <div class="high"><i></i> High priority</div>
                                </template>
                                <template x-if="t.block_kind">
                                    <div class="block-info" x-text="'Blocked: ' + t.block_kind"></div>
                                </template>
                                <template x-if="t.last_failure_error">
                                    <div class="err" x-text="t.last_failure_error"></div>
                                </template>
                                <div class="time" x-show="t.created_at || t.completed_at" x-text="timeAgo(t.completed_at || t.started_at || t.created_at)"></div>
                            </article>
                        </template>
                        <template x-if="getTasksByStatus(col.id).length === 0">
                            <div class="empty">No tasks</div>
                        </template>
                    </div>
                </section>
            </template>
        </div>
    </main>

    <script>
        function kanbanApp() {
            return {
                boards: [],
                currentBoard: '',
                tasks: [],
                lastSync: '',
                loading: false,
                columns: [
                    { id: 'running', name: 'In Progress', color: 'var(--primary)' },
                    { id: 'triage', name: 'Triage', color: 'var(--muted-fg)' },
                    { id: 'todo', name: 'Todo', color: 'var(--muted-fg)' },
                    { id: 'scheduled', name: 'Scheduled', color: 'var(--muted-fg)' },
                    { id: 'ready', name: 'Ready', color: 'var(--primary)' },
                    { id: 'blocked', name: 'Blocked', color: 'var(--destructive)' },
                    { id: 'review', name: 'Review', color: 'var(--primary)' },
                    { id: 'done', name: 'Done', color: 'var(--muted-fg)' },
                    { id: 'archived', name: 'Archived', color: 'var(--muted-fg)' }
                ],
                async init() {
                    try {
                        const res = await fetch('/api/boards');
                        this.boards = await res.json();
                        if (this.boards.length > 0) {
                            this.currentBoard = this.boards[0];
                            await this.fetchTasks();
                        }
                    } catch (e) {
                        console.error('Failed to init boards', e);
                    }
                    setInterval(() => {
                        if (this.currentBoard) this.fetchTasks();
                    }, 10000);
                },
                selectBoard(b) {
                    if (this.currentBoard === b) return;
                    this.currentBoard = b;
                    this.fetchTasks();
                },
                async fetchTasks() {
                    if (!this.currentBoard) return;
                    this.loading = true;
                    try {
                        const res = await fetch(`/api/boards/${encodeURIComponent(this.currentBoard)}/tasks`);
                        this.tasks = await res.json();
                        this.lastSync = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
                    } catch (e) {
                        console.error('Failed to fetch tasks', e);
                    } finally {
                        this.loading = false;
                    }
                },
                getTasksByStatus(status) {
                    return this.tasks.filter(t => t.status === status);
                },
                get blockedTasks() {
                    return this.tasks.filter(t => t.status === 'blocked');
                },
                get stats() {
                    const n = s => this.tasks.filter(t => t.status === s).length;
                    const dim = 'color: var(--muted-fg)';
                    const plus = 'color: var(--primary)';
                    const bad = 'color: var(--destructive)';
                    return [
                        { label: 'Total', value: this.columns.reduce((a, c) => a + n(c.id), 0), style: '' },
                        { label: 'In Progress', value: n('running'), style: plus },
                        { label: 'Blocked', value: n('blocked'), style: n('blocked') ? bad : dim },
                        { label: 'Review', value: n('review'), style: n('review') ? plus : dim },
                        { label: 'Done', value: n('done'), style: dim }
                    ];
                },
                timeAgo(ts) {
                    if (!ts) return '';
                    let ms = typeof ts === 'number' ? ts : Number(ts);
                    if (!Number.isFinite(ms)) ms = Date.parse(ts);
                    if (!Number.isFinite(ms)) return '';
                    if (ms < 1e12) ms *= 1000;
                    const diff = Math.max(0, Date.now() - ms);
                    const m = Math.floor(diff / 60000);
                    if (m < 1) return 'just now';
                    if (m < 60) return m + 'm ago';
                    const h = Math.floor(m / 60);
                    if (h < 24) return h + 'h ago';
                    const d = Math.floor(h / 24);
                    if (d < 30) return d + 'd ago';
                    return new Date(ms).toLocaleDateString();
                }
            }
        }
    </script>
</body>
</html>
"""
