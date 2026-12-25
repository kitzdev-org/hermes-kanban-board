import base64
import hmac
import os
import sqlite3
from typing import List, Optional
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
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


# ponytail: HTTP Basic over stdlib hmac; swap for session cookie + IdP if multi-user ever arrives
@app.middleware("http")
async def basic_auth(request, call_next):
    if request.url.path == "/healthz":
        return await call_next(request)
    if not AUTH_PASS:
        return JSONResponse({"detail": "KANBAN_PASSWORD not configured"}, status_code=503)
    ok = False
    header = request.headers.get("authorization", "")
    if header.lower().startswith("basic "):
        try:
            user, _, pw = base64.b64decode(header[6:].strip()).decode().partition(":")
            ok = hmac.compare_digest(user, AUTH_USER) and hmac.compare_digest(pw, AUTH_PASS)
        except Exception:
            ok = False
    if not ok:
        return JSONResponse(
            {"detail": "Unauthorized"},
            status_code=401,
            headers={"WWW-Authenticate": 'Basic realm="Hermes Kanban"'},
        )
    return await call_next(request)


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


PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Hermes Kanban</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <script src="https://unpkg.com/alpinejs@3.x.x/dist/cdn.min.js" defer></script>
    <style>
        html, body { overflow-x: clip; }
        .scroll-thin::-webkit-scrollbar { height: 10px; width: 8px; }
        .scroll-thin::-webkit-scrollbar-thumb { background: #1e293b; border-radius: 9999px; }
        .scroll-thin::-webkit-scrollbar-track { background: transparent; }
        [x-cloak] { display: none !important; }
    </style>
</head>
<body class="bg-[#0a0f1c] text-slate-100 min-h-screen antialiased" x-data="kanbanApp()" x-cloak>

    <header class="sticky top-0 z-30 bg-[#0a0f1c]/85 backdrop-blur border-b border-slate-800/80">
        <div class="max-w-[1700px] mx-auto px-4 sm:px-6 h-14 flex items-center justify-between gap-4">
            <div class="flex items-center gap-2.5 min-w-0">
                <div class="w-7 h-7 rounded-md bg-gradient-to-br from-indigo-500 to-violet-600 grid place-items-center shrink-0">
                    <svg class="w-4 h-4 text-white" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5"><path stroke-linecap="round" d="M4 6h6M4 12h9M4 18h5"/></svg>
                </div>
                <span class="font-semibold tracking-tight text-[15px] truncate">Hermes Kanban</span>
                <span class="hidden sm:flex items-center gap-1.5 text-[11px] text-emerald-400/90 font-medium ml-1">
                    <span class="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse"></span>
                    <span x-text="lastSync ? 'synced ' + lastSync : 'live'"></span>
                </span>
            </div>

            <div class="flex items-center gap-2">
                <nav class="hidden md:flex items-center gap-1 bg-slate-900/80 border border-slate-800 rounded-lg p-0.5" aria-label="Boards">
                    <template x-for="b in boards" :key="b">
                        <button @click="selectBoard(b)"
                                class="px-3 py-1 rounded-md text-xs font-medium transition whitespace-nowrap"
                                :class="currentBoard === b ? 'bg-slate-700 text-white shadow-sm' : 'text-slate-400 hover:text-slate-200'"
                                x-text="b"></button>
                    </template>
                </nav>
                <select x-show="boards.length > 0" x-model="currentBoard" @change="fetchTasks()"
                        class="md:hidden bg-slate-900 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs focus:outline-none focus:ring-2 focus:ring-indigo-500">
                    <template x-for="b in boards" :key="b">
                        <option :value="b" x-text="b"></option>
                    </template>
                </select>
                <button @click="fetchTasks()"
                        class="inline-flex items-center gap-1.5 bg-slate-900 hover:bg-slate-800 active:bg-slate-800 border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-medium text-slate-200 transition focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500">
                    <svg class="w-3.5 h-3.5" :class="loading ? 'animate-spin' : ''" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M4 4v6h6M20 20v-6h-6M5 19a9 9 0 0 0 15-4M19 5A9 9 0 0 0 4 9"/></svg>
                    Refresh
                </button>
            </div>
        </div>
    </header>

    <template x-if="blockedTasks.length > 0">
        <div class="bg-amber-500/10 border-b border-amber-500/25">
            <div class="max-w-[1700px] mx-auto px-4 sm:px-6 py-2.5 flex flex-wrap items-center gap-x-3 gap-y-1">
                <svg class="w-4 h-4 text-amber-400 shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path stroke-linecap="round" stroke-linejoin="round" d="M12 9v3.5m0 3.5h.01M10.3 3.9 2.6 17.1A2 2 0 0 0 4.3 20h15.4a2 2 0 0 0 1.7-2.9L13.7 3.9a2 2 0 0 0-3.4 0Z"/></svg>
                <span class="text-sm font-medium text-amber-200" x-text="blockedTasks.length + (blockedTasks.length === 1 ? ' task blocked' : ' tasks blocked') + ' — needs attention'"></span>
                <span class="text-[11px] font-mono text-amber-400/70 truncate" x-text="blockedTasks.map(t => t.id).join(' · ')"></span>
            </div>
        </div>
    </template>

    <main class="max-w-[1700px] mx-auto px-4 sm:px-6 pt-5 pb-10">
        <div class="grid grid-cols-2 sm:grid-cols-5 gap-2.5 mb-5">
            <template x-for="s in stats" :key="s.label">
                <div class="bg-slate-900/60 border border-slate-800/80 rounded-xl px-3.5 py-2.5">
                    <div class="text-[11px] uppercase tracking-wider text-slate-500 font-medium" x-text="s.label"></div>
                    <div class="text-2xl font-semibold tabular-nums mt-0.5" :class="s.tone" x-text="s.value"></div>
                </div>
            </template>
        </div>

        <div class="flex gap-3.5 overflow-x-auto scroll-thin pb-4 items-stretch">
            <template x-for="col in columns" :key="col.id">
                <section class="w-[272px] sm:w-[288px] shrink-0 bg-slate-900/40 border border-slate-800/70 rounded-xl flex flex-col max-h-[calc(100vh-220px)]">
                    <div class="flex items-center justify-between px-3.5 py-3 border-b border-slate-800/70">
                        <div class="flex items-center gap-2 min-w-0">
                            <span class="w-1.5 h-1.5 rounded-full shrink-0" :class="col.dot"></span>
                            <h2 class="text-[11px] font-semibold tracking-widest uppercase text-slate-300 truncate" x-text="col.name"></h2>
                        </div>
                        <span class="text-[11px] font-mono px-1.5 py-0.5 rounded-md bg-slate-800/80 text-slate-400 tabular-nums" x-text="getTasksByStatus(col.id).length"></span>
                    </div>
                    <div class="flex-1 overflow-y-auto scroll-thin p-2.5 space-y-2">
                        <template x-for="t in getTasksByStatus(col.id)" :key="t.id">
                            <article class="group bg-slate-900 border border-slate-800 rounded-lg p-3 transition hover:border-slate-600/80 hover:bg-slate-900/90"
                                     :class="t.status === 'blocked' ? 'border-amber-500/40 bg-amber-500/[0.04] hover:border-amber-500/60' : (t.status === 'running' ? 'border-indigo-500/30' : '')">
                                <div class="flex items-center justify-between gap-2 mb-1.5">
                                    <span class="text-[10px] font-mono text-slate-500 truncate" x-text="t.id"></span>
                                    <span class="text-[10px] font-medium px-1.5 py-0.5 rounded shrink-0 truncate max-w-[120px]"
                                          :class="t.assignee ? 'bg-slate-800 text-slate-300' : 'bg-slate-800/50 text-slate-500'"
                                          x-text="t.assignee || 'unassigned'"></span>
                                </div>
                                <h3 class="text-[13px] font-medium text-slate-100 leading-snug break-words" x-text="t.title"></h3>
                                <template x-if="t.priority >= 100">
                                    <div class="mt-2 inline-flex items-center gap-1 text-[10px] font-semibold text-rose-300 bg-rose-500/10 border border-rose-500/20 rounded px-1.5 py-0.5">
                                        <span class="w-1 h-1 rounded-full bg-rose-400"></span> High priority
                                    </div>
                                </template>
                                <template x-if="t.block_kind">
                                    <div class="mt-2 text-[11px] text-amber-300 bg-amber-500/10 border border-amber-500/20 rounded px-2 py-1" x-text="'Blocked: ' + t.block_kind"></div>
                                </template>
                                <template x-if="t.last_failure_error">
                                    <div class="mt-1.5 text-[11px] text-rose-300/90 bg-rose-500/5 border border-rose-500/15 rounded px-2 py-1 line-clamp-2 break-words" x-text="t.last_failure_error"></div>
                                </template>
                                <div class="mt-2.5 flex items-center gap-2 text-[10px] text-slate-500" x-show="t.created_at || t.completed_at">
                                    <span x-text="timeAgo(t.completed_at || t.started_at || t.created_at)"></span>
                                </div>
                            </article>
                        </template>
                        <template x-if="getTasksByStatus(col.id).length === 0">
                            <div class="text-center text-[11px] text-slate-600 py-6 select-none">No tasks</div>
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
                    { id: 'running', name: 'In Progress', dot: 'bg-indigo-400' },
                    { id: 'triage', name: 'Triage', dot: 'bg-fuchsia-400' },
                    { id: 'todo', name: 'Todo', dot: 'bg-slate-400' },
                    { id: 'scheduled', name: 'Scheduled', dot: 'bg-sky-400' },
                    { id: 'ready', name: 'Ready', dot: 'bg-cyan-400' },
                    { id: 'blocked', name: 'Blocked', dot: 'bg-amber-400' },
                    { id: 'review', name: 'Review', dot: 'bg-violet-400' },
                    { id: 'done', name: 'Done', dot: 'bg-emerald-400' }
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
                    return [
                        { label: 'Total', value: this.columns.reduce((a, c) => a + n(c.id), 0), tone: 'text-slate-100' },
                        { label: 'In Progress', value: n('running'), tone: 'text-indigo-300' },
                        { label: 'Blocked', value: n('blocked'), tone: n('blocked') ? 'text-amber-300' : 'text-slate-400' },
                        { label: 'Review', value: n('review'), tone: 'text-violet-300' },
                        { label: 'Done', value: n('done'), tone: 'text-emerald-300' }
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
