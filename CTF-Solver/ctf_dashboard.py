#!/usr/bin/env python3
"""
CTF-Solver 精美 Web 控制台
=======================
一款专为 CTF 竞赛设计的赛博朋克风任务管理面板

功能特性：
- 赛区进度仪表盘（实时攻克百分比）
- 任务全生命周期管理（新建/执行中/已完成/暂停/中止/删除）
- 工具面板（Nmap扫描、目录爆破、命令执行、编码解码、SQL注入、密码破解）
- Flag 捕获记录追踪
- WebSocket 实时日志流
- AI 助手对话面板（集成 MCP）
- 告警通知系统
"""

# ==================== 虚拟环境自动切换 ====================
# 检测是否在正确虚拟环境中运行，自动切换到 .venv
import sys
from pathlib import Path

script_dir = Path(__file__).parent.resolve()
venv_dir = script_dir / ".venv"
venv_python = venv_dir / "bin" / "python"

# 用 sys.prefix 判断是否已在正确的 venv 中
# venv 的 sys.prefix 指向 .venv 目录本身
_in_venv = (
    venv_dir.exists()
    and (
        str(sys.prefix).startswith(str(venv_dir))
        or Path(sys.prefix).resolve() == venv_dir.resolve()
    )
)

if venv_python.exists() and not _in_venv:
    import os
    env = os.environ.copy()
    # 优先把 venv 的 bin 目录加入 PATH
    env["PATH"] = f"{str(venv_dir / 'bin')}:{env.get('PATH', '')}"
    env["VIRTUAL_ENV"] = str(venv_dir.resolve())
    for key in ["__PYVENV_LAUNCHER__"]:
        env.pop(key, None)
    print(f"[CTF-Solver] 自动切换到虚拟环境: {venv_python}", file=sys.stderr)
    os.execve(str(venv_python), [str(venv_python), __file__] + sys.argv[1:], env)

import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import secrets
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.parse
import uuid
import zipfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from enum import Enum
from functools import wraps
from io import BytesIO
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests
from flask import (
    Flask, Response, abort, jsonify, redirect, render_template,
    request, send_file, send_from_directory, stream_with_context, url_for
)
from flask_socketio import SocketIO, emit

# ==================== Skills 模块导入 ====================
import sys
sys.path.insert(0, str(Path(__file__).parent))
try:
    from skills.encoder import EncoderDecoder
    from skills.steganography import SteganographyAnalyzer
    SKILLS_AVAILABLE = True
except ImportError:
    SKILLS_AVAILABLE = False
    logger.warning("Skills 模块未找到，降级运行")

# ==================== CTF Tools Bridge ====================
CTF_TOOLS_AVAILABLE = False
_ctf_tools_module = None
try:
    sys.path.insert(0, str(Path(__file__).parent))
    import tools as ctf_tools_module
    CTF_TOOLS_AVAILABLE = True
except ImportError:
    pass  # CTF Tools 模块未找到，Bridge 降级

# ==================== 配置 ====================
BASE_DIR = Path(__file__).parent.resolve()
DB_PATH = BASE_DIR / "ctf_data.db"
SESSION_DIR = BASE_DIR / "sessions"
WORKSPACE_DIR = BASE_DIR / "workspaces"
SESSION_DIR.mkdir(exist_ok=True)
WORKSPACE_DIR.mkdir(exist_ok=True)

# ==================== 日志配置 ====================
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.FileHandler(BASE_DIR / "ctf_dashboard.log"),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("CTF-Dashboard")

# ==================== Flask 应用 ====================
app = Flask(__name__, 
            template_folder=str(BASE_DIR / "templates"),
            static_folder=str(BASE_DIR / "static"))
app.config["SECRET_KEY"] = secrets.token_hex(32)
app.config["MAX_CONTENT_LENGTH"] = 100 * 1024 * 1024  # 100MB

socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")

# ==================== 数据库初始化 ====================
def init_db():
    """初始化 SQLite 数据库"""
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS challenges (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                uuid TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                category TEXT DEFAULT 'mixed',
                difficulty TEXT DEFAULT 'medium',
                target TEXT,
                port INTEGER,
                url TEXT,
                points INTEGER DEFAULT 0,
                status TEXT DEFAULT 'pending',
                flag TEXT,
                flag_hash TEXT,
                area TEXT DEFAULT 'main',
                tags TEXT DEFAULT '',
                notes TEXT DEFAULT '',
                created_at TEXT DEFAULT (datetime('now')),
                updated_at TEXT DEFAULT (datetime('now')),
                solved_at TEXT
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS submissions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                challenge_id TEXT,
                flag TEXT,
                correct INTEGER DEFAULT 0,
                submitted_at TEXT DEFAULT (datetime('now')),
                ip_address TEXT,
                response_time_ms INTEGER
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS areas (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                display_name TEXT,
                icon TEXT,
                color TEXT DEFAULT '#38bdf8',
                order_index INTEGER DEFAULT 0,
                total_score INTEGER DEFAULT 0,
                earned_score INTEGER DEFAULT 0
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS tools_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tool_name TEXT,
                command TEXT,
                output TEXT,
                status TEXT,
                duration_ms INTEGER,
                created_at TEXT DEFAULT (datetime('now'))
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT UNIQUE NOT NULL,
                name TEXT,
                created_at TEXT DEFAULT (datetime('now')),
                last_active TEXT DEFAULT (datetime('now'))
            )
        """)
        # 初始化默认赛区
        default_areas = [
            ("web", "洞见·虚实", "🌐", "#38bdf8", 1),
            ("pwn", "执刃·循迹", "⚔️", "#f87171", 2),
            ("crypto", "铸剑·止戈", "🔐", "#a78bfa", 3),
            ("misc", "明理·陪皛", "🔍", "#34d399", 4),
        ]
        for area in default_areas:
            conn.execute("""
                INSERT OR IGNORE INTO areas (name, display_name, icon, color, order_index)
                VALUES (?, ?, ?, ?, ?)
            """, area)
        conn.commit()

init_db()

# ==================== 辅助函数 ====================

def json_response(data: Any, status: int = 200) -> Response:
    """统一 JSON 响应格式"""
    resp = jsonify(data)
    resp.status_code = status
    return resp

def generate_uuid() -> str:
    return str(uuid.uuid4())

def hash_flag(flag: str) -> str:
    return hashlib.sha256(flag.encode()).hexdigest()[:16]

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def time_ago(dt_str: str) -> str:
    """返回相对时间字符串"""
    try:
        dt = datetime.fromisoformat(dt_str.replace('Z', '+00:00'))
        diff = datetime.now() - dt
        if diff.total_seconds() < 60:
            return "刚刚"
        elif diff.total_seconds() < 3600:
            return f"{int(diff.total_seconds()/60)}分钟前"
        elif diff.total_seconds() < 86400:
            return f"{int(diff.total_seconds()/3600)}小时前"
        else:
            return f"{int(diff.total_seconds()/86400)}天前"
    except:
        return dt_str

def broadcast_event(event_type: str, data: Dict):
    """向所有 WebSocket 客户端广播事件"""
    try:
        socketio.emit(event_type, data, broadcast=True)
    except Exception as e:
        logger.error(f"Broadcast error: {e}")

def run_async(func: Callable) -> Callable:
    """在后台线程执行异步任务"""
    @wraps(func)
    def wrapper(*args, **kwargs):
        thread = threading.Thread(target=func, args=args, kwargs=kwargs, daemon=True)
        thread.start()
        return thread
    return wrapper

# ==================== CTF 任务执行引擎 ====================

class TaskStatus(Enum):
    PENDING = "pending"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"

@dataclass
class TaskContext:
    """任务执行上下文"""
    task_id: str
    challenge_uuid: str
    tool: str
    command: str
    target: str
    status: str = "pending"
    result: Any = None
    error: str = None
    started_at: float = field(default_factory=time.time)
    completed_at: float = None
    log_lines: List[str] = field(default_factory=list)

class CTFTaskExecutor:
    """CTF 任务执行器"""
    
    def __init__(self):
        self.tasks: Dict[str, TaskContext] = {}
        self.executor = ThreadPoolExecutor(max_workers=10)
    
    def submit(self, task: TaskContext) -> str:
        self.tasks[task.task_id] = task
        self.executor.submit(self._run_task, task)
        return task.task_id
    
    def _run_task(self, task: TaskContext):
        """执行具体任务"""
        task.status = "running"
        task.started_at = time.time()
        broadcast_event("task_update", {
            "task_id": task.task_id,
            "status": "running",
            "started_at": task.started_at
        })
        
        try:
            logger.info(f"[Task {task.task_id}] Executing: {task.command}")
            task.log_lines.append(f"[{datetime.now().strftime('%H:%M:%S')}] 🚀 开始执行: {task.tool}")
            
            # 根据工具类型分发
            if task.tool == "nmap":
                result = self._run_nmap(task)
            elif task.tool == "gobuster":
                result = self._run_gobuster(task)
            elif task.tool == "sqlmap":
                result = self._run_sqlmap(task)
            elif task.tool == "command":
                result = self._run_command(task)
            elif task.tool == "decode":
                result = self._run_decode(task)
            elif task.tool == "hashcat":
                result = self._run_hashcat(task)
            elif task.tool == "stegsolve":
                result = self._run_stegsolve(task)
            elif task.tool == "ropgadget":
                result = self._run_ropgadget(task)
            elif task.tool == "checksec":
                result = self._run_checksec(task)
            else:
                result = self._run_generic(task)
            
            task.result = result
            task.status = "completed"
            task.completed_at = time.time()
            duration = (task.completed_at - task.started_at) * 1000
            task.log_lines.append(f"[{datetime.now().strftime('%H:%M:%S')}] ✅ 任务完成 (耗时 {duration/1000:.1f}s)")
            
            broadcast_event("task_update", {
                "task_id": task.task_id,
                "status": "completed",
                "result": str(result)[:500],
                "completed_at": task.completed_at,
                "duration_ms": int(duration)
            })
            
        except Exception as e:
            task.status = "failed"
            task.error = str(e)
            task.completed_at = time.time()
            task.log_lines.append(f"[{datetime.now().strftime('%H:%M:%S')}] ❌ 执行失败: {e}")
            logger.error(f"[Task {task.task_id}] Error: {e}")
            
            broadcast_event("task_update", {
                "task_id": task.task_id,
                "status": "failed",
                "error": str(e)
            })
    
    def _run_command(self, task: TaskContext) -> str:
        try:
            result = subprocess.run(
                task.command, shell=True, capture_output=True,
                text=True, timeout=300
            )
            output = result.stdout + result.stderr
            task.log_lines.append(f"📄 输出:\n{output[:1000]}")
            return output
        except subprocess.TimeoutExpired:
            raise Exception("命令执行超时 (5分钟)")
        except Exception as e:
            raise Exception(f"命令执行失败: {e}")
    
    def _run_nmap(self, task: TaskContext) -> str:
        """Nmap 端口扫描"""
        output_file = WORKSPACE_DIR / f"nmap_{task.task_id}.xml"
        cmd = f"nmap -sV -sC -oX {output_file} {task.target}"
        try:
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=120)
            output = result.stdout
            task.log_lines.append(f"🔍 扫描目标: {task.target}")
            
            # 解析开放端口
            ports = re.findall(r'(\d+)/open', output)
            if ports:
                task.log_lines.append(f"🚪 发现开放端口: {', '.join(ports)}")
            
            return output
        except Exception as e:
            raise Exception(f"Nmap扫描失败: {e}")
    
    def _run_gobuster(self, task: TaskContext) -> str:
        """目录/文件枚举"""
        wordlist = "/usr/share/wordlists/dirb/common.txt"
        cmd = f"gobuster dir -u {task.target} -w {wordlist} -t 50 -q"
        try:
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=180)
            output = result.stdout
            task.log_lines.append(f"📂 枚举目录: {task.target}")
            
            found = re.findall(r'\/([^\s]+)\s+', output)
            if found:
                task.log_lines.append(f"✨ 发现目录/文件: {', '.join(found[:10])}")
            
            return output
        except Exception as e:
            raise Exception(f"目录爆破失败: {e}")
    
    def _run_sqlmap(self, task: TaskContext) -> str:
        """SQL注入检测"""
        cmd = f"sqlmap -u {task.target} --batch --level=2"
        try:
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=300)
            output = result.stdout
            task.log_lines.append(f"💉 SQL注入检测: {task.target}")
            
            if "is vulnerable" in output.lower():
                task.log_lines.append("⚠️ 发现SQL注入漏洞!")
            
            return output
        except Exception as e:
            raise Exception(f"SQLMap失败: {e}")
    
    def _run_decode(self, task: TaskContext) -> str:
        """编码解码"""
        data = task.command  # 解码内容
        results = []
        
        # Base64
        try:
            decoded = base64.b64decode(data).decode('utf-8', errors='replace')
            results.append(f"Base64解码: {decoded}")
        except: pass
        
        # Hex
        try:
            decoded = bytes.fromhex(data.replace('0x', '')).decode('utf-8', errors='replace')
            results.append(f"Hex解码: {decoded}")
        except: pass
        
        # URL
        decoded = urllib.parse.unquote(data)
        if decoded != data:
            results.append(f"URL解码: {decoded}")
        
        # ROT13
        decoded = data.translate(str.maketrans(
            'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz',
            'NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm'
        ))
        if decoded != data:
            results.append(f"ROT13: {decoded}")
        
        task.log_lines.append(f"🔐 编码分析完成")
        return "\n".join(results) if results else "未能识别编码格式"
    
    def _run_hashcat(self, task: TaskContext) -> str:
        """密码破解"""
        cmd = f"hashcat -a 0 -m 0 {task.command} /usr/share/wordlists/rockyou.txt --force"
        try:
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=300)
            output = result.stdout
            task.log_lines.append(f"🔓 密码破解任务已提交")
            return output
        except Exception as e:
            raise Exception(f"Hashcat失败: {e}")
    
    def _run_stegsolve(self, task: TaskContext) -> str:
        """隐写分析"""
        cmd = f"python3 -c \"from stegano import lsb; print(lsb.reveal('{task.command}'))\""
        try:
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=60)
            output = result.stdout.strip()
            if output:
                task.log_lines.append(f"🎨 隐写内容: {output}")
            return output
        except Exception as e:
            raise Exception(f"隐写分析失败: {e}")
    
    def _run_ropgadget(self, task: TaskContext) -> str:
        """ROP Gadget 搜索"""
        cmd = f"ROPgadget --binary {task.command} --only 'pop|ret' | head -50"
        try:
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=60)
            output = result.stdout
            gadgets = output.strip().split('\n')
            task.log_lines.append(f"⚙️ 找到 {len(gadgets)} 个 ROP Gadgets")
            return output
        except Exception as e:
            raise Exception(f"ROPgadget失败: {e}")
    
    def _run_checksec(self, task: TaskContext) -> str:
        """二进制安全检查"""
        cmd = f"checksec --file={task.command}"
        try:
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=30)
            output = result.stdout
            task.log_lines.append(f"🔍 二进制分析: {task.command}")
            
            # 解析安全特性
            if "NX enabled" in output:
                task.log_lines.append("⚠️ NX enabled (栈不可执行)")
            if "PIE enabled" in output:
                task.log_lines.append("✅ PIE enabled (地址随机化)")
            
            return output
        except Exception as e:
            raise Exception(f"Checksec失败: {e}")
    
    def _run_generic(self, task: TaskContext) -> str:
        return self._run_command(task)
    
    def pause(self, task_id: str) -> bool:
        if task_id in self.tasks:
            self.tasks[task_id].status = "paused"
            broadcast_event("task_update", {"task_id": task_id, "status": "paused"})
            return True
        return False
    
    def cancel(self, task_id: str) -> bool:
        if task_id in self.tasks:
            self.tasks[task_id].status = "cancelled"
            broadcast_event("task_update", {"task_id": task_id, "status": "cancelled"})
            return True
        return False
    
    def get_status(self, task_id: str) -> Optional[Dict]:
        if task_id in self.tasks:
            t = self.tasks[task_id]
            return {
                "task_id": t.task_id,
                "tool": t.tool,
                "status": t.status,
                "log": "\n".join(t.log_lines),
                "result": t.result,
                "error": t.error,
                "started_at": t.started_at,
                "completed_at": t.completed_at
            }
        return None

executor = CTFTaskExecutor()

# ==================== API 路由 ====================

@app.route("/")
def index():
    """主控制台页面"""
    return render_template("dashboard.html")

@app.route("/api/health")
def health():
    return json_response({
        "status": "running",
        "uptime": time.time(),
        "version": "2.0.0",
        "db_path": str(DB_PATH)
    })

# ==================== 任务管理 API ====================

@app.route("/api/tasks", methods=["GET"])
def get_tasks():
    """获取所有任务"""
    conn = get_db()
    tasks = conn.execute("""
        SELECT * FROM challenges ORDER BY created_at DESC
    """).fetchall()
    conn.close()
    
    result = []
    for t in tasks:
        task_dict = dict(t)
        # 合并正在运行的任务状态
        for tid, ctx in executor.tasks.items():
            if ctx.challenge_uuid == t["uuid"]:
                task_dict["running_status"] = ctx.status
                task_dict["running_log"] = "\n".join(ctx.log_lines)
        result.append(task_dict)
    
    return json_response({"tasks": result})

@app.route("/api/tasks", methods=["POST"])
def create_task():
    """创建新任务"""
    data = request.get_json()
    
    name = data.get("name", "未命名任务")
    tool = data.get("tool", "command")
    target = data.get("target", "")
    command = data.get("command", "")
    category = data.get("category", "mixed")
    difficulty = data.get("difficulty", "medium")
    flag = data.get("flag", "")
    area = data.get("area", "main")
    points = data.get("points", 0)
    tags = data.get("tags", "")
    
    task_uuid = generate_uuid()
    flag_hash = hash_flag(flag) if flag else ""
    
    conn = get_db()
    cursor = conn.execute("""
        INSERT INTO challenges 
        (uuid, name, tool, target, command, category, difficulty, flag, flag_hash, area, points, tags)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (task_uuid, name, tool, target, command, category, difficulty, flag, flag_hash, area, points, tags))
    conn.commit()
    conn.close()
    
    # 创建执行任务
    task_ctx = TaskContext(
        task_id=generate_uuid(),
        challenge_uuid=task_uuid,
        tool=tool,
        command=command,
        target=target
    )
    executor.submit(task_ctx)
    
    broadcast_event("task_created", {
        "uuid": task_uuid,
        "name": name,
        "tool": tool,
        "status": "running"
    })
    
    logger.info(f"创建任务: {name} [{task_uuid}]")
    return json_response({"uuid": task_uuid, "status": "running"})

@app.route("/api/tasks/<task_id>", methods=["GET"])
def get_task(task_id):
    conn = get_db()
    task = conn.execute("SELECT * FROM challenges WHERE uuid = ?", (task_id,)).fetchone()
    conn.close()
    
    if not task:
        return json_response({"error": "任务不存在"}, 404)
    
    result = dict(task)
    # 合并运行时状态
    for tid, ctx in executor.tasks.items():
        if ctx.challenge_uuid == task_id:
            result["running_status"] = ctx.status
            result["running_log"] = "\n".join(ctx.log_lines)
            result["result"] = ctx.result
            result["error"] = ctx.error
    
    return json_response(result)

@app.route("/api/tasks/<task_id>", methods=["PUT"])
def update_task(task_id):
    """更新任务"""
    data = request.get_json()
    conn = get_db()
    
    fields = []
    values = []
    for key in ["name", "status", "notes", "flag", "points", "tags"]:
        if key in data:
            fields.append(f"{key} = ?")
            values.append(data[key])
    
    if fields:
        values.append(task_id)
        conn.execute(f"UPDATE challenges SET {', '.join(fields)}, updated_at = datetime('now') WHERE uuid = ?", values)
        conn.commit()
    
    conn.close()
    return json_response({"status": "updated"})

@app.route("/api/tasks/<task_id>", methods=["DELETE"])
def delete_task(task_id):
    """删除任务"""
    conn = get_db()
    conn.execute("DELETE FROM challenges WHERE uuid = ?", (task_id,))
    conn.commit()
    conn.close()
    
    # 取消关联的执行任务
    for tid, ctx in executor.tasks.items():
        if ctx.challenge_uuid == task_id:
            executor.cancel(tid)
    
    broadcast_event("task_deleted", {"uuid": task_id})
    return json_response({"status": "deleted"})

@app.route("/api/tasks/<task_id>/pause", methods=["POST"])
def pause_task(task_id):
    for tid, ctx in executor.tasks.items():
        if ctx.challenge_uuid == task_id:
            executor.pause(tid)
            return json_response({"status": "paused"})
    return json_response({"error": "任务未运行"}, 400)

@app.route("/api/tasks/<task_id>/resume", methods=["POST"])
def resume_task(task_id):
    # 重新提交任务
    conn = get_db()
    task = conn.execute("SELECT * FROM challenges WHERE uuid = ?", (task_id,)).fetchone()
    conn.close()
    
    if task:
        ctx = TaskContext(
            task_id=generate_uuid(),
            challenge_uuid=task_id,
            tool=task["tool"],
            command=task["command"],
            target=task["target"]
        )
        executor.submit(ctx)
        return json_response({"status": "running"})
    
    return json_response({"error": "任务不存在"}, 404)

@app.route("/api/tasks/<task_id>/cancel", methods=["POST"])
def cancel_task(task_id):
    for tid, ctx in executor.tasks.items():
        if ctx.challenge_uuid == task_id:
            executor.cancel(tid)
            return json_response({"status": "cancelled"})
    return json_response({"error": "任务未运行"}, 400)

# ==================== Flag 提交 API ====================

@app.route("/api/submit", methods=["POST"])
def submit_flag():
    """提交 Flag"""
    data = request.get_json()
    flag = data.get("flag", "").strip()
    challenge_id = data.get("challenge_id")
    
    if not flag:
        return json_response({"error": "Flag 不能为空"}, 400)
    
    conn = get_db()
    
    # 获取题目
    if challenge_id:
        challenge = conn.execute("SELECT * FROM challenges WHERE uuid = ?", (challenge_id,)).fetchone()
    else:
        # 自动查找匹配的题目
        flag_hash = hash_flag(flag)
        challenge = conn.execute("SELECT * FROM challenges WHERE flag_hash = ? OR flag = ?", 
                                (flag_hash, flag)).fetchone()
    
    if not challenge:
        conn.close()
        return json_response({"correct": False, "message": "Flag 不正确"})
    
    # 记录提交
    conn.execute("""
        INSERT INTO submissions (challenge_id, flag, correct, ip_address)
        VALUES (?, ?, 1, ?)
    """, (challenge["uuid"], flag, request.remote_addr))
    
    # 更新题目状态
    if challenge["status"] != "completed":
        conn.execute("""
            UPDATE challenges 
            SET status = 'completed', solved_at = datetime('now')
            WHERE uuid = ?
        """, (challenge["uuid"],))
        
        # 更新赛区得分
        area = conn.execute("SELECT * FROM areas WHERE name = ?", (challenge["area"],)).fetchone()
        if area:
            conn.execute("""
                UPDATE areas SET earned_score = earned_score + ? WHERE name = ?
            """, (challenge["points"], challenge["area"]))
        
        conn.commit()
        
        broadcast_event("flag_captured", {
            "challenge_id": challenge["uuid"],
            "name": challenge["name"],
            "points": challenge["points"],
            "area": challenge["area"]
        })
        
        logger.info(f"🎉 Flag捕获: {challenge['name']} ({challenge['points']}分)")
    
    conn.close()
    return json_response({
        "correct": True,
        "challenge": dict(challenge) if challenge else None,
        "message": f"✅ 正确! +{challenge['points'] if challenge else 0}分"
    })

@app.route("/api/flags", methods=["GET"])
def get_flags():
    """获取所有已捕获的Flag"""
    conn = get_db()
    submissions = conn.execute("""
        SELECT s.*, c.name as challenge_name, c.category, c.points
        FROM submissions s
        LEFT JOIN challenges c ON s.challenge_id = c.uuid
        WHERE s.correct = 1
        ORDER BY s.submitted_at DESC
    """).fetchall()
    conn.close()
    
    return json_response({"flags": [dict(s) for s in submissions]})

# ==================== 赛区管理 API ====================

@app.route("/api/areas", methods=["GET"])
def get_areas():
    """获取所有赛区"""
    conn = get_db()
    areas = conn.execute("SELECT * FROM areas ORDER BY order_index").fetchall()
    
    # 计算每个赛区的题目进度
    result = []
    for area in areas:
        area_dict = dict(area)
        challenges = conn.execute("""
            SELECT COUNT(*) as total, 
                   SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) as solved
            FROM challenges WHERE area = ?
        """, (area["name"],)).fetchone()
        
        area_dict["total_challenges"] = challenges["total"]
        area_dict["solved_challenges"] = challenges["solved"]
        area_dict["progress"] = round(
            (challenges["solved"] / challenges["total"] * 100) 
            if challenges["total"] > 0 else 0, 1
        )
        result.append(area_dict)
    
    conn.close()
    return json_response({"areas": result})

@app.route("/api/areas", methods=["POST"])
def create_area():
    """创建新赛区"""
    data = request.get_json()
    conn = get_db()
    cursor = conn.execute("""
        INSERT INTO areas (name, display_name, icon, color, order_index)
        VALUES (?, ?, ?, ?, ?)
    """, (
        data["name"],
        data.get("display_name", data["name"]),
        data.get("icon", "📁"),
        data.get("color", "#38bdf8"),
        data.get("order_index", 0)
    ))
    conn.commit()
    conn.close()
    return json_response({"id": cursor.lastrowid})

@app.route("/api/areas/<area_name>/stats")
def area_stats(area_name):
    """赛区详细统计"""
    conn = get_db()
    
    challenges = conn.execute("""
        SELECT * FROM challenges WHERE area = ? ORDER BY created_at DESC
    """, (area_name,)).fetchall()
    
    submissions = conn.execute("""
        SELECT COUNT(*) as total, 
               SUM(CASE WHEN correct = 1 THEN 1 ELSE 0 END) as correct
        FROM submissions s
        JOIN challenges c ON s.challenge_id = c.uuid
        WHERE c.area = ?
    """, (area_name,)).fetchone()
    
    conn.close()
    
    return json_response({
        "challenges": [dict(c) for c in challenges],
        "submissions": dict(submissions)
    })

# ==================== 工具执行 API ====================

@app.route("/api/tools/execute", methods=["POST"])
def execute_tool():
    """执行安全工具"""
    data = request.get_json()
    tool = data.get("tool")
    target = data.get("target", "")
    args = data.get("args", {})
    
    task_id = generate_uuid()
    task = TaskContext(
        task_id=task_id,
        challenge_uuid=generate_uuid(),
        tool=tool,
        command=str(args),
        target=target
    )
    executor.submit(task)
    
    return json_response({"task_id": task_id, "status": "running"})

@app.route("/api/tools/<task_id>/output")
def tool_output(task_id):
    """获取工具输出"""
    status = executor.get_status(task_id)
    if status:
        return json_response(status)
    return json_response({"error": "Task not found"}, 404)

@app.route("/api/tools/logs")
def tools_log():
    """获取工具执行日志"""
    conn = get_db()
    logs = conn.execute("""
        SELECT * FROM tools_log ORDER BY created_at DESC LIMIT 100
    """).fetchall()
    conn.close()
    return json_response({"logs": [dict(l) for l in logs]})

# ==================== 批量操作 API ====================

@app.route("/api/tasks/batch", methods=["POST"])
def batch_operations():
    """批量操作任务"""
    data = request.get_json()
    operations = data.get("operations", [])
    
    results = []
    for op in operations:
        task_id = op.get("task_id")
        action = op.get("action")
        
        if action == "delete":
            # 删除
            conn = get_db()
            conn.execute("DELETE FROM challenges WHERE uuid = ?", (task_id,))
            conn.commit()
            conn.close()
            results.append({"task_id": task_id, "status": "deleted"})
        
        elif action == "pause":
            executor.pause(task_id)
            results.append({"task_id": task_id, "status": "paused"})
        
        elif action == "cancel":
            executor.cancel(task_id)
            results.append({"task_id": task_id, "status": "cancelled"})
    
    broadcast_event("batch_update", {"results": results})
    return json_response({"results": results})

@app.route("/api/import/challenges", methods=["POST"])
def import_challenges():
    """批量导入题目"""
    data = request.get_json()
    challenges = data.get("challenges", [])
    
    conn = get_db()
    imported = 0
    for c in challenges:
        try:
            conn.execute("""
                INSERT INTO challenges (uuid, name, category, difficulty, target, url, points, area, tags)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                generate_uuid(),
                c.get("name", ""),
                c.get("category", "mixed"),
                c.get("difficulty", "medium"),
                c.get("target", ""),
                c.get("url", ""),
                c.get("points", 0),
                c.get("area", "main"),
                c.get("tags", "")
            ))
            imported += 1
        except Exception as e:
            logger.error(f"导入题目失败: {e}")
    
    conn.commit()
    conn.close()
    
    broadcast_event("challenges_imported", {"count": imported})
    return json_response({"imported": imported})

# ==================== 文件管理 API ====================

@app.route("/api/files/upload", methods=["POST"])
def upload_file():
    """上传文件到工作区"""
    if "file" not in request.files:
        return json_response({"error": "No file provided"}, 400)
    
    file = request.files["file"]
    if file.filename == "":
        return json_response({"error": "No file selected"}, 400)
    
    # 安全检查
    filename = os.path.basename(file.filename)
    filepath = WORKSPACE_DIR / filename
    
    file.save(filepath)
    logger.info(f"上传文件: {filename}")
    
    return json_response({
        "filename": filename,
        "path": str(filepath),
        "size": os.path.getsize(filepath)
    })

@app.route("/api/files/list")
def list_files():
    """列出工作区文件"""
    files = []
    for f in WORKSPACE_DIR.iterdir():
        if f.is_file():
            files.append({
                "name": f.name,
                "size": f.stat().st_size,
                "modified": datetime.fromtimestamp(f.stat().st_mtime).isoformat()
            })
    return json_response({"files": files})

@app.route("/api/files/download/<filename>")
def download_file(filename):
    return send_from_directory(WORKSPACE_DIR, filename)

# ==================== 统计 API ====================

@app.route("/api/stats")
def get_stats():
    """获取全局统计"""
    conn = get_db()
    
    # 题目统计
    total = conn.execute("SELECT COUNT(*) as c FROM challenges").fetchone()["c"]
    solved = conn.execute("SELECT COUNT(*) as c FROM challenges WHERE status = 'completed'").fetchone()["c"]
    running = len([t for t in executor.tasks.values() if t.status == "running"])
    
    # 得分统计
    total_points = conn.execute("SELECT SUM(points) as s FROM challenges WHERE status = 'completed'").fetchone()["s"] or 0
    
    # 提交统计
    submissions_today = conn.execute("""
        SELECT COUNT(*) as c FROM submissions 
        WHERE date(submitted_at) = date('now')
    """).fetchone()["c"]
    
    # 分类统计
    by_category = conn.execute("""
        SELECT category, COUNT(*) as total,
               SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) as solved
        FROM challenges GROUP BY category
    """).fetchall()
    
    conn.close()
    
    return json_response({
        "total_challenges": total,
        "solved_challenges": solved,
        "running_tasks": running,
        "total_points": total_points,
        "submissions_today": submissions_today,
        "by_category": [dict(c) for c in by_category]
    })

# ==================== 编码/解码 API ====================

@app.route("/api/encode", methods=["POST"])
def encode_data():
    """编码数据"""
    try:
        data = request.json.get("data", "")
        method = request.json.get("method", "base64")
        if not SKILLS_AVAILABLE:
            return jsonify({"error": "Skills 模块未安装"}), 500
        encoder = EncoderDecoder()
        result = encoder.execute(f"encode_{method}", data=data)
        return jsonify({"result": result, "method": method})
    except Exception as e:
        logger.error(f"[encode] error: {e}")
        return jsonify({"error": str(e)}), 500

@app.route("/api/decode", methods=["POST"])
def decode_data():
    """解码数据"""
    try:
        data = request.json.get("data", "")
        method = request.json.get("method", "base64")
        if not SKILLS_AVAILABLE:
            return jsonify({"error": "Skills 模块未安装"}), 500
        encoder = EncoderDecoder()
        result = encoder.execute(f"decode_{method}", data=data)
        return jsonify({"result": result, "method": method})
    except Exception as e:
        logger.error(f"[decode] error: {e}")
        return jsonify({"error": str(e)}), 500

@app.route("/api/auto-decode", methods=["POST"])
def auto_decode():
    """自动检测并递归解码"""
    try:
        data = request.json.get("data", "")
        max_depth = request.json.get("max_depth", 20)
        if not SKILLS_AVAILABLE:
            return jsonify({"error": "Skills 模块未安装"}), 500
        encoder = EncoderDecoder()
        result = encoder.execute("auto_decode", data=data, max_depth=max_depth)
        return jsonify(result)
    except Exception as e:
        logger.error(f"[auto-decode] error: {e}")
        return jsonify({"error": str(e)}), 500

@app.route("/api/encode-methods", methods=["GET"])
def encode_methods():
    """获取支持的编码方法列表"""
    try:
        if not SKILLS_AVAILABLE:
            return jsonify({"methods": ["base64", "hex", "url", "rot13", "binary", "octal"]})
        encoder = EncoderDecoder()
        result = encoder.execute("list_methods", data="")
        return jsonify(result)
    except Exception as e:
        logger.error(f"[encode-methods] error: {e}")
        return jsonify({"error": str(e)}), 500

# ==================== 隐写分析 API ====================

@app.route("/api/stego/analyze", methods=["POST"])
def stego_analyze():
    """隐写分析接口：支持文件上传 + 自动跑所有工具"""
    try:
        # 支持两种格式：1) FormData文件上传  2) JSON {file_path: "..."}
        if request.content_type and "multipart/form-data" in request.content_type:
            file = request.files.get("file")
            if not file:
                return jsonify({"ok": False, "error": "请上传文件"}), 400
            tmp = tempfile.mkdtemp(prefix="stego_")
            file_path = os.path.join(tmp, file.filename or "upload")
            file.save(file_path)
        else:
            data = request.json or {}
            file_path = data.get("file_path", "").strip()
            if not file_path:
                return jsonify({"ok": False, "error": "请提供 file_path"}), 400
            if not os.path.exists(file_path):
                return jsonify({"ok": False, "error": f"文件不存在: {file_path}"}), 400

        analyzer = SteganographyAnalyzer()
        results = {}
        found_flag = ""

        # 1. 文件基本信息（用系统 file 命令）
        try:
            fi_result = subprocess.run(["file", file_path], capture_output=True, text=True, timeout=10)
            results["file_info"] = fi_result.stdout.strip()
        except:
            results["file_info"] = ""

        # 2. 全部 8 个隐写工具
        tools = [
            ("lsb",      "lsb_extract"),
            ("exif",     "exif_analyze"),
            ("binwalk",  "binwalk_scan"),
            ("zsteg",    "zsteg_extract"),
            ("steghide", "steghide_extract"),
            ("strings",  "strings_extract"),
            ("entropy",  "file_entropy"),
            ("open010",  "open_010editor"),
        ]
        for label, cmd in tools:
            try:
                r = analyzer.execute(cmd, filepath=file_path)
                # 统一读取所有可能的输出 key（兼容各种工具返回格式）
                def _read_output(r):
                    # 优先字符串输出
                    for k in ["output", "data", "stdout", "result", "message", "exif_data", "hex_preview", "suggestion"]:
                        v = r.get(k)
                        if isinstance(v, str) and v.strip():
                            return v
                    # strings 工具返回 list
                    strings_list = r.get("strings", [])
                    if isinstance(strings_list, list) and strings_list:
                        return "\n".join(strings_list[:200])
                    return ""

                output = _read_output(r)
                # 如果 status=error，优先显示 message
                if r.get("status") == "error":
                    output = r.get("message", r.get("install_hint", "")) or r.get("error", "")

                import re as _re
                # 优先从 flags 字段取
                flags_in_result = r.get("flags", [])
                if flags_in_result:
                    found_flag = flags_in_result[0]
                    output = (output + "\n" + "\n".join(flags_in_result)).strip()

                flag_match = _re.search(r"flag\{[^}]{3,80}\}", output, _re.I)
                results[label] = {
                    "output": output,
                    "found": flag_match.group() if flag_match else (flags_in_result[0] if flags_in_result else ""),
                    "error": r.get("message", "") if r.get("status") == "error" else ""
                }
                if (flag_match or flags_in_result) and not found_flag:
                    found_flag = flag_match.group() if flag_match else flags_in_result[0]
            except Exception as ex:
                results[label] = {"output": "", "error": str(ex)}

        return jsonify({
            "ok": True,
            "file_path": file_path,
            "file_info": results.get("file_info", ""),
            "tools": {k: v for k, v in results.items() if k != "file_info"},
            "found_flag": found_flag,
        })
    except Exception as e:
        logger.error(f"[stego/analyze] error: {e}")
        return jsonify({"ok": False, "error": str(e)}), 500


@app.route("/api/stego/run", methods=["POST"])
def stego_run():
    """运行单个隐写工具"""
    try:
        data = request.json or {}
        tool = data.get("tool", "")
        file_path = data.get("file_path", "").strip()

        if not file_path or not os.path.exists(file_path):
            return jsonify({"ok": False, "error": "文件不存在"}), 400
        if not tool:
            return jsonify({"ok": False, "error": "请指定工具名"}), 400

        # 工具名映射
        tool_map = {
            "lsb": "lsb_extract", "exif": "exif_analyze",
            "binwalk": "binwalk_scan", "zsteg": "zsteg_extract",
            "steghide": "steghide_extract", "strings": "strings_extract",
            "entropy": "file_entropy", "open010": "open_010editor",
        }
        cmd = tool_map.get(tool, tool)

        analyzer = SteganographyAnalyzer()
        r = analyzer.execute(cmd, filepath=file_path)
        output = r.get("output", r.get("stdout", r.get("stderr", "")))

        import re as _re
        flag_match = _re.search(r"flag\{[^}]{3,80}\}", output, _re.I)
        found = flag_match.group() if flag_match else ""

        return jsonify({
            "ok": True, "tool": tool, "file_path": file_path,
            "output": output, "found": found,
        })
    except Exception as e:
        logger.error(f"[stego/run] error: {e}")
        return jsonify({"ok": False, "error": str(e)}), 500

@app.route("/api/stego/open-editor", methods=["POST"])
def stego_open_editor():
    """用 010 Editor 打开文件"""
    try:
        file_path = request.json.get("file_path", "")
        if not os.path.exists(file_path):
            return jsonify({"error": f"文件不存在: {file_path}"}), 400
        subprocess.Popen(["open", "-a", "010 Editor", file_path])
        return jsonify({"status": "opened", "editor": "010 Editor", "file_path": file_path})
    except Exception as e:
        logger.error(f"[stego/open-editor] error: {e}")
        return jsonify({"error": str(e)}), 500

@app.route("/api/stego/methods", methods=["GET"])
def stego_methods():
    """获取隐写分析方法列表"""
    try:
        if not SKILLS_AVAILABLE:
            return jsonify({"methods": ["lsb_extract", "zsteg", "steghide", "binwalk", "exiftool"]})
        analyzer = SteganographyAnalyzer()
        result = analyzer.execute("list_methods", file_path="")
        return jsonify(result)
    except Exception as e:
        logger.error(f"[stego/methods] error: {e}")
        return jsonify({"error": str(e)}), 500

# ==================== Skills API ====================

@app.route("/api/skills", methods=["GET"])
def list_skills():
    """获取可用 Skills 列表"""
    try:
        if not SKILLS_AVAILABLE:
            return jsonify({"skills": []})
        skills_list = []
        skills_dir = Path(__file__).parent / "skills"
        if skills_dir.exists():
            for f in skills_dir.iterdir():
                if f.is_dir() and not f.name.startswith("_"):
                    skills_list.append({"name": f.name, "path": str(f)})
        return jsonify({"skills": skills_list})
    except Exception as e:
        logger.error(f"[skills/list] error: {e}")
        return jsonify({"error": str(e)}), 500

@app.route("/api/skills/execute", methods=["POST"])
def execute_skill():
    """执行 Skill 命令"""
    try:
        category = request.json.get("category", "")
        command = request.json.get("command", "")
        data = request.json.get("data", "")
        params = request.json.get("params", {})
        
        # 支持多种参数名
        filepath = params.get("filepath") or data or params.get("file_path", "")
        
        if not SKILLS_AVAILABLE:
            return jsonify({"error": "Skills 模块未安装"}), 500
        if category == "encoder":
            encoder = EncoderDecoder()
            result = encoder.execute(command, data=data, **params)
            return jsonify({"result": result})
        elif category == "steganography":
            analyzer = SteganographyAnalyzer()
            # 使用 filepath 参数
            result = analyzer.execute(command, filepath=filepath, **params)
            return jsonify({"result": result})
        else:
            return jsonify({"error": f"未知 category: {category}"}), 400
    except Exception as e:
        logger.error(f"[skills/execute] error: {e}")
        return jsonify({"error": str(e)}), 500

# ==================== CTF Tools Bridge API ====================

@app.route("/api/ctf-tools/categories", methods=["GET"])
def ctf_tools_categories():
    """获取 CTF Tools 分类"""
    try:
        if not CTF_TOOLS_AVAILABLE:
            return jsonify({"categories": ["pwn", "crypto", "web", "reverse", "misc"], "_degraded": True})
        categories = getattr(ctf_tools_module, "CATEGORIES", ["pwn", "crypto", "web", "reverse", "misc"])
        return jsonify({"categories": categories})
    except Exception as e:
        logger.error(f"[ctf-tools/categories] error: {e}")
        return jsonify({"categories": ["pwn", "crypto", "web", "reverse", "misc"], "_degraded": True})

@app.route("/api/ctf-tools/list", methods=["GET"])
def ctf_tools_list():
    """获取 CTF Tools 工具列表"""
    try:
        if not CTF_TOOLS_AVAILABLE:
            return jsonify({"tools": {}, "total": 0, "_degraded": True, "message": "CTF Tools 模块未安装"})
        tools = getattr(ctf_tools_module, "TOOLS", {})
        total = getattr(ctf_tools_module, "TOTAL_TOOLS", len(tools))
        return jsonify({"tools": tools, "total": total})
    except Exception as e:
        logger.error(f"[ctf-tools/list] error: {e}")
        return jsonify({"error": str(e)}), 500

@app.route("/api/ctf-tools/call", methods=["POST"])
def ctf_tools_call():
    """调用 CTF Tools 函数"""
    try:
        category = request.json.get("category", "")
        tool = request.json.get("tool", "")
        params = request.json.get("params", {})
        if not CTF_TOOLS_AVAILABLE:
            return jsonify({"error": "CTF Tools 模块未安装", "_degraded": True}), 500
        if hasattr(ctf_tools_module, tool):
            fn = getattr(ctf_tools_module, tool)
            if callable(fn):
                result = fn(**params)
                return jsonify({"result": result, "tool": tool, "category": category})
            else:
                return jsonify({"error": f"{tool} 不是可调用函数"}), 400
        elif hasattr(ctf_tools_module, "decode_various"):
            result = ctf_tools_module.decode_various(params.get("data", ""), params)
            return jsonify({"result": result, "tool": tool, "category": category})
        else:
            return jsonify({"error": f"未找到工具: {tool}"}), 404
    except Exception as e:
        logger.error(f"[ctf-tools/call] error: {e}")
        return jsonify({"error": str(e)}), 500

# ==================== WebSocket 事件 ====================

@socketio.on("connect")
def on_connect():
    logger.info("WebSocket 客户端连接")
    emit("connected", {"status": "ok"})

@socketio.on("disconnect")
def on_disconnect():
    logger.info("WebSocket 客户端断开")

@socketio.on("subscribe")
def on_subscribe(data):
    """订阅特定事件"""
    emit("subscribed", {"channels": data.get("channels", [])})


# ==================== CTF 全自动战斗机器人 API ====================

import threading as _threading

# 全局 bot 实例和锁
_battle_bots: Dict[str, dict] = {}
_battle_lock = _threading.Lock()


def _bot_progress_callback(bot_id: str):
    """生成一个回调闭包，用于推送进度"""
    def _on_step(data):
        with _battle_lock:
            if bot_id in _battle_bots:
                _battle_bots[bot_id]["steps"].append(data)
                # 通过 SocketIO 推送
                try:
                    socketio.emit("battle_step", {"bot_id": bot_id, **data}, room=bot_id)
                except:
                    pass
    return _on_step


@app.route("/api/battle/scan", methods=["POST"])
def battle_scan():
    """步骤1：扫描题目目录"""
    data = request.json or {}
    folder = data.get("folder", "").strip()
    if not folder:
        return jsonify({"status": "error", "message": "请提供题目目录路径"}), 400
    if not os.path.isdir(folder):
        return jsonify({"status": "error", "message": f"目录不存在: {folder}"}), 400

    try:
        from battle_bot import CTFBattleBot
        bot = CTFBattleBot()
        result = bot.step_scan(folder)
        return jsonify(result)
    except Exception as e:
        logger.error(f"[battle_scan] error: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/battle/start-env", methods=["POST"])
def battle_start_env():
    """步骤2：启动 Docker 环境"""
    data = request.json or {}
    folder = data.get("folder", "").strip()
    if not folder or not os.path.isdir(folder):
        return jsonify({"status": "error", "message": "目录无效"}), 400

    try:
        from battle_bot import CTFBattleBot, DirScanner, DockerManager
        scanner = DirScanner()
        scanner.scan(folder)
        docker = DockerManager()
        result = docker.build_and_run(os.path.dirname(scanner.dockerfile or folder), scanner.port)
        return jsonify(result)
    except Exception as e:
        logger.error(f"[battle_start_env] error: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/battle/gen-exp", methods=["POST"])
def battle_gen_exp():
    """步骤3：Claude AI 生成 EXP"""
    data = request.json or {}
    folder = data.get("folder", "").strip()
    port = data.get("port", 80)
    challenge_type = data.get("challenge_type", "web")

    try:
        from battle_bot import CTFBattleBot, ClaudeBrain, DirScanner
        scanner = DirScanner()
        scanner.scan(folder)
        scanner.port = port

        from config import CLAUDE_API_KEY, CLAUDE_BASE_URL, CLAUDE_MODEL, DNS_LOG_DOMAIN
        base_url = data.get("base_url", "").strip() or CLAUDE_BASE_URL
        api_key = data.get("api_key", "").strip() or CLAUDE_API_KEY
        model = data.get("model", "").strip() or CLAUDE_MODEL
        if not api_key:
            return jsonify({"status": "error", "message": "Claude API Key 未配置，请在 config.py 设置"}), 400

        brain = ClaudeBrain(api_key)
        brain.base_url = base_url.rstrip("/")
        brain.api_format = "openai"
        brain.model = model
        report = scanner.get_report()

        if challenge_type.startswith("pwn"):
            arch = "amd64"
            prompt = brain.gen_exp_prompt(report).replace("{{arch}}", arch)
        else:
            dns_hint = f"可用 DNS log: http://{DNS_LOG_DOMAIN}/?t=" if DNS_LOG_DOMAIN else ""
            prompt = brain.gen_web_exp_prompt(report).replace("{{dns_hint}}", dns_hint)
            prompt = prompt.replace("{{port}}", str(port))
            prompt = prompt.replace("{port}", str(port))

        ai_response = brain.ask(prompt)
        code = brain.extract_code(ai_response)

        if not code or len(code) < 50:
            return jsonify({"status": "error", "message": f"Claude 未返回有效代码: {ai_response[:300]}"}), 500

        return jsonify({"status": "success", "code": code, "ai_response": ai_response[:500]})
    except Exception as e:
        logger.error(f"[battle_gen_exp] error: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/battle/run-exp", methods=["POST"])
def battle_run_exp():
    """步骤4：运行 EXP"""
    data = request.json or {}
    code = data.get("code", "").strip()
    target = data.get("target", "").strip()
    timeout = data.get("timeout", 60)

    if not code:
        return jsonify({"status": "error", "message": "无 EXP 代码"}), 400
    if not target:
        return jsonify({"status": "error", "message": "请提供目标地址（如 127.0.0.1:10000）"}), 400

    try:
        from battle_bot import EXPRunner
        runner = EXPRunner()
        result = runner.run(code, target, timeout=timeout)
        return jsonify(result)
    except Exception as e:
        logger.error(f"[battle_run_exp] error: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/battle/submit", methods=["POST"])
def battle_submit():
    """步骤5：提交 flag"""
    data = request.json or {}
    flag = data.get("flag", "").strip()
    challenge_id = data.get("challenge_id")

    if not flag:
        return jsonify({"status": "error", "message": "无 flag 可提交"}), 400

    try:
        from battle_bot import CTFdSubmitter
        submit = CTFdSubmitter()
        result = submit.submit(flag, challenge_id)
        return jsonify(result)
    except Exception as e:
        logger.error(f"[battle_submit] error: {e}")
        return jsonify({"status": "error", "message": str(e)}), 500


@app.route("/api/battle/full-auto", methods=["POST"])
def battle_full_auto():
    """全自动一条龙（后台线程执行）"""
    data = request.json or {}
    folder = data.get("folder", "").strip()
    api_key = data.get("api_key", "")
    base_url = data.get("base_url", "")
    model = data.get("model", "")
    port = data.get("port", 80)
    notify_room = data.get("room", "battle_broadcast")

    if not folder or not os.path.isdir(folder):
        return jsonify({"status": "error", "message": "目录无效"}), 400

    import uuid
    bot_id = str(uuid.uuid4())[:8]

    def _run():
        try:
            from battle_bot import CTFBattleBot, DirScanner
            from config import CLAUDE_BASE_URL, CLAUDE_MODEL
            bot_base_url = base_url.strip() or CLAUDE_BASE_URL
            bot_model = model.strip() or CLAUDE_MODEL
            bot = CTFBattleBot(api_key=api_key, base_url=bot_base_url, model=bot_model)
            bot.scanner.port = port

            # 回调：通过 SocketIO 推送每步进度
            def _on_step(step_data):
                try:
                    socketio.emit("battle_step", {"bot_id": bot_id, **step_data}, room=notify_room)
                except:
                    pass

            bot.on_step = _on_step

            result = bot.full_auto(folder)
            bot.cleanup()

            # 推送最终结果
            try:
                socketio.emit("battle_done", {"bot_id": bot_id, **result}, room=notify_room)
            except:
                pass

            # 写入数据库
            try:
                conn = _get_db()
                conn.execute("""
                    INSERT INTO submissions (challenge_name, flag, status, source)
                    VALUES (?, ?, ?, ?)
                """, (os.path.basename(folder), result.get("flag", ""), result.get("status", ""), "battle_bot"))
                conn.commit()
            except:
                pass
        except Exception as e:
            logger.error(f"[battle_full_auto thread] error: {e}")

    _thread = _threading.Thread(target=_run, daemon=True)
    _thread.start()

    return jsonify({"status": "started", "bot_id": bot_id, "message": "全自动战斗已启动，请监听 SocketIO 获取进度"})


@app.route("/api/battle/test-conn", methods=["POST"])
def battle_test_conn():
    """测试 Claude API 连接"""
    data = request.json or {}
    base_url = data.get("base_url", "").strip()
    api_key = data.get("api_key", "").strip()
    model = data.get("model", "").strip()

    if not base_url:
        return jsonify({"ok": False, "message": "请填写中转站地址"}), 400
    if not api_key:
        return jsonify({"ok": False, "message": "请填写 API Key"}), 400

    try:
        from config import CLAUDE_BASE_URL, CLAUDE_MODEL
        from battle_bot import ClaudeBrain

        brain = ClaudeBrain(api_key=api_key)
        brain.base_url = base_url.rstrip("/")
        brain.api_format = "openai"
        brain.model = model or "claude-sonnet-4-6"
        brain.max_tokens = 50

        resp = brain.client.post(
            "/v1/chat/completions",
            json={
                "model": brain.model,
                "messages": [{"role": "user", "content": "Reply with just the word HELLO"}],
                "max_tokens": 20,
            }
        )
        resp.raise_for_status()
        result = resp.json()
        content = result["choices"][0]["message"]["content"].strip()
        return jsonify({
            "ok": True,
            "model": result.get("model", model),
            "content": content,
            "message": f"连接成功，模型回复: {content}"
        })
    except Exception as e:
        return jsonify({"ok": False, "message": str(e)}), 500


@app.route("/api/mcp/tools", methods=["GET"])
def mcp_tools():
    """获取 MCP 工具列表"""
    try:
        from ctf_mcp_server import mcp
        import asyncio
        tools = asyncio.run(mcp.list_tools())
        return jsonify({
            "ok": True,
            "count": len(tools),
            "tools": [{"name": t.name, "description": t.description or ""} for t in tools]
        })
    except Exception as e:
        return jsonify({"ok": False, "tools": [], "message": str(e)}), 500


@app.route("/api/battle/status", methods=["GET"])
def battle_status():
    """获取战斗机器人状态"""
    return jsonify({
        "bots": _battle_bots,
        "config": {
            "docker_available": True,
            "claude_configured": bool(os.getenv("CLAUDE_API_KEY")),
            "ctfd_configured": bool(os.getenv("CTFD_TOKEN")),
        }
    })


@app.route("/api/battle/stop/<bot_id>", methods=["POST"])
def battle_stop(bot_id: str):
    """停止某个战斗机器人"""
    with _battle_lock:
        if bot_id in _battle_bots:
            bot = _battle_bots[bot_id].get("bot")
            if bot:
                bot.cleanup()
            del _battle_bots[bot_id]
            return jsonify({"status": "stopped"})
    return jsonify({"status": "not_found"})


# ==================== 主程序 ====================

if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description="CTF-Solver Dashboard")
    parser.add_argument("--host", default="0.0.0.0", help="绑定主机")
    parser.add_argument("--port", type=int, default=5001, help="监听端口")
    parser.add_argument("--debug", action="store_true", help="调试模式")
    args = parser.parse_args()
    
    logger.info(f"""
╔══════════════════════════════════════════════════════╗
║           CTF-Solver Dashboard v2.0                  ║
║──────────────────────────────────────────────────────║
║  🌐 访问地址: http://{args.host}:{args.port}                 
║  📊 状态面板: http://{args.host}:{args.port}/               
║──────────────────────────────────────────────────────║
║  [Ctrl+C] 停止服务                                   ║
╚══════════════════════════════════════════════════════╝
    """)
    
    # macOS 兼容性：禁用 reloader，避免多进程冲突
    app.run(host=args.host, port=args.port, debug=args.debug,
            threaded=True, use_reloader=False)
