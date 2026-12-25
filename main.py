import os
import sqlite3
from typing import List, Optional
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

app = FastAPI(title="Hermes Kanban Viewer", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

BOARDS_DIR = os.getenv("BOARDS_DIR", "/home/hermes/.hermes/kanban/boards")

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
    try:
        # Use URI connection with mode=ro or timeout so WAL-mode DBs can be read safely
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT id, title, body, assignee, status, priority, created_at, started_at, completed_at, block_kind, last_failure_error FROM tasks").fetchall()
        tasks = [dict(r) for r in rows]
        conn.close()
        return tasks
    except Exception as e:
        # Fallback to standard connect if URI mode=ro fails
        try:
            conn = sqlite3.connect(db_path, timeout=5.0)
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT id, title, body, assignee, status, priority, created_at, started_at, completed_at, block_kind, last_failure_error FROM tasks").fetchall()
            tasks = [dict(r) for r in rows]
            conn.close()
            return tasks
        except Exception as e2:
            raise HTTPException(status_code=500, detail=str(e2))

@app.get("/", response_class=HTMLResponse)
def index():
    return """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Hermes Kanban Board</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <script src="https://unpkg.com/alpinejs@3.x.x/dist/cdn.min.js" defer></script>
</head>
<body class="bg-slate-950 text-slate-100 min-h-screen font-sans" x-data="kanbanApp()">
    <header class="bg-slate-900 border-b border-slate-800 sticky top-0 z-30 px-6 py-4 flex flex-col sm:flex-row justify-between items-center gap-4">
        <div class="flex items-center gap-3">
            <div class="w-3 h-3 rounded-full bg-emerald-500 animate-pulse"></div>
            <h1 class="text-xl font-bold tracking-tight">Hermes Kanban Viewer</h1>
        </div>
        <div class="flex items-center gap-4">
            <select x-model="currentBoard" @change="fetchTasks()" class="bg-slate-800 border border-slate-700 rounded-lg px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-indigo-500">
                <template x-for="b in boards" :key="b">
                    <option :value="b" x-text="b"></option>
                </template>
            </select>
            <button @click="fetchTasks()" class="bg-indigo-600 hover:bg-indigo-500 text-white px-3 py-1.5 rounded-lg text-sm transition">Refresh</button>
        </div>
    </header>

    <!-- Blocked Alert Banner -->
    <template x-if="blockedTasks.length > 0">
        <div class="bg-amber-950/80 border-b border-amber-800 text-amber-200 px-6 py-3 flex items-center justify-between shadow-lg">
            <div class="flex items-center gap-2 font-medium text-sm">
                <svg class="w-5 h-5 text-amber-400 shrink-0" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M12 9v2m0 4h.01m-6.938 4h13.856c1.54 0 2.502-1.667 1.732-3L13.732 4c-.77-1.333-2.694-1.333-3.464 0L3.34 16c-.77 1.333.192 3 1.732 3z"/></svg>
                <span x-text="blockedTasks.length + ' task(s) currently blocked needing attention!'"></span>
            </div>
            <div class="text-xs text-amber-300 font-mono" x-text="blockedTasks.map(t => t.id).join(', ')"></div>
        </div>
    </template>

    <main class="p-6 max-w-[1600px] mx-auto">
        <div class="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 xl:grid-cols-8 gap-4 overflow-x-auto pb-6">
            <template x-for="col in columns" :key="col.id">
                <div class="bg-slate-900/60 border border-slate-800/80 rounded-xl p-4 flex flex-col min-h-[70vh]">
                    <div class="flex justify-between items-center mb-3 pb-2 border-b border-slate-800">
                        <h2 class="font-semibold text-sm tracking-wider uppercase text-slate-300" x-text="col.name"></h2>
                        <span class="text-xs px-2 py-0.5 rounded-full bg-slate-800 text-slate-400 font-mono" x-text="getTasksByStatus(col.id).length"></span>
                    </div>
                    <div class="flex-1 space-y-3 overflow-y-auto pr-1">
                        <template x-for="t in getTasksByStatus(col.id)" :key="t.id">
                            <div class="bg-slate-900 border rounded-lg p-3 shadow-sm hover:border-slate-700 transition space-y-2 relative"
                                 :class="t.status === 'blocked' ? 'border-amber-600/60 bg-amber-950/20' : 'border-slate-800'">
                                <div class="flex justify-between items-start gap-2">
                                    <span class="text-xs font-mono text-slate-500" x-text="t.id"></span>
                                    <span class="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 font-medium" x-text="t.assignee || 'unassigned'"></span>
                                </div>
                                <h3 class="text-sm font-medium text-slate-200 leading-snug" x-text="t.title"></h3>
                                <template x-if="t.block_kind">
                                    <div class="text-[11px] bg-amber-900/40 text-amber-300 px-2 py-1 rounded border border-amber-800/50" x-text="'Block: ' + t.block_kind"></div>
                                </template>
                                <template x-if="t.last_failure_error">
                                    <div class="text-[11px] bg-rose-950/40 text-rose-300 px-2 py-1 rounded border border-rose-900/50 truncate" x-text="t.last_failure_error"></div>
                                </template>
                            </div>
                        </template>
                    </div>
                </div>
            </template>
        </div>
    </main>

    <script>
        function kanbanApp() {
            return {
                boards: [],
                currentBoard: '',
                tasks: [],
                columns: [
                    { id: 'running', name: 'In Progress' },
                    { id: 'triage', name: 'Triage' },
                    { id: 'todo', name: 'Todo' },
                    { id: 'scheduled', name: 'Scheduled' },
                    { id: 'ready', name: 'Ready' },
                    { id: 'blocked', name: 'Blocked' },
                    { id: 'review', name: 'Review' },
                    { id: 'done', name: 'Done' }
                ],
                async init() {
                    try {
                        let res = await fetch('/api/boards');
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
                async fetchTasks() {
                    if (!this.currentBoard) return;
                    try {
                        let res = await fetch(`/api/boards/${this.currentBoard}/tasks`);
                        this.tasks = await res.json();
                    } catch (e) {
                        console.error('Failed to fetch tasks', e);
                    }
                },
                getTasksByStatus(status) {
                    return this.tasks.filter(t => t.status === status);
                },
                get blockedTasks() {
                    return this.tasks.filter(t => t.status === 'blocked');
                }
            }
        }
    </script>
</body>
</html>
"""