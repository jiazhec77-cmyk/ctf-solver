#!/usr/bin/env python3
"""
CTF 全自动战斗机器人 - 核心引擎
===============================
完整流程：目录扫描 → AI分析漏洞 → Docker启动环境 → AI生成EXP → 运行打靶 → 提取flag → 提交CTFd
"""

import base64
import json
import os
import re
import subprocess
import tempfile
import threading
import time
import zipfile
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import httpx

# 尝试导入配置
try:
    from config import (
        CLAUDE_API_KEY, CLAUDE_BASE_URL, CLAUDE_MODEL, CLAUDE_API_FORMAT, CLAUDE_MAX_TOKENS,
        CTFD_URL, CTFD_TOKEN, CTFD_USERNAME, CTFD_PASSWORD,
        DNS_LOG_TOKEN, DNS_LOG_DOMAIN,
        AUTO_START_DOCKER, AUTO_SUBMIT_FLAG, AUTO_SUBMIT_DELAY,
        DOCKER_PORT_RANGE_START, DOCKER_PORT_RANGE_END, LOG_FILE, LOG_LEVEL
    )
except ImportError:
    CLAUDE_API_KEY = CLAUDE_BASE_URL = CTFD_URL = CTFD_TOKEN = CTFD_USERNAME = CTFD_PASSWORD = ""
    DNS_LOG_TOKEN = DNS_LOG_DOMAIN = ""
    CLAUDE_MODEL = "claude-sonnet-4-6"
    CLAUDE_API_FORMAT = "openai"
    CLAUDE_MAX_TOKENS = 8192
    AUTO_START_DOCKER = AUTO_SUBMIT_FLAG = True
    AUTO_SUBMIT_DELAY = 3
    DOCKER_PORT_RANGE_START, DOCKER_PORT_RANGE_END = 10000, 60000
    LOG_FILE = "battle_bot.log"
    LOG_LEVEL = "INFO"


# ==================== 日志 ====================
def log(msg: str, level: str = "INFO"):
    ts = datetime.now().strftime("%H:%M:%S")
    line = f"[{ts}] [{level}] {msg}"
    print(line)
    try:
        with open(LOG_FILE, "a") as f:
            f.write(line + "\n")
    except:
        pass


# ==================== 题目目录扫描器 ====================
class DirScanner:
    """深度扫描题目目录，提取所有关键文件"""

    def __init__(self):
        self.dir: str = ""
        self.dockerfile: Optional[str] = None
        self.docker_compose: Optional[str] = None
        self.elf: Optional[str] = None
        self.libc: Optional[str] = None
        self.ld: Optional[str] = None
        self.web_files: List[str] = []
        self.source_files: List[Dict[str, str]] = []
        self.hints: List[str] = []
        self.readme: str = ""
        self.port: int = 80
        self.challenge_type: str = "unknown"
        self.binary_arch: str = ""
        self.binary_info: str = ""
        self.vuln_hints: List[str] = []

    def scan(self, folder: str) -> "DirScanner":
        """扫描整个目录"""
        self.dir = os.path.abspath(folder)
        if not os.path.isdir(self.dir):
            raise ValueError(f"目录不存在: {folder}")

        for root, dirs, files in os.walk(self.dir):
            # 跳过隐藏目录和 __pycache__
            dirs[:] = [d for d in dirs if not d.startswith(".") and d != "__pycache__"]
            for f in files:
                if f.startswith("."):
                    continue
                self._process_file(os.path.join(root, f), f)

        self._detect_challenge_type()
        self._parse_docker()
        self._get_binary_info()
        self._get_source_code()
        return self

    def _process_file(self, path: str, name: str):
        ext = name.lower()
        # Docker
        if ext == "dockerfile":
            self.dockerfile = path
        elif ext == "docker-compose.yml" or ext == "docker-compose.yaml":
            self.docker_compose = path
        # PWN 二进制
        elif any(ext.endswith(e) for e in [".elf", ".bin", ".out"]) or \
             ("." not in name and not name.startswith(".")):
            self.elf = path
        elif "libc" in name.lower() and (".so" in ext or ".so." in name):
            self.libc = path
        elif "ld" in name.lower() and (".so" in ext or name.startswith("ld-")):
            self.ld = path
        # Web 源码
        elif ext in ["php", "py", "js", "jsp", "asp", "aspx", "java", "go", "rb", "cs", "c", "cpp", "h"]:
            self.web_files.append(path)
        # 文档
        elif ext in ["txt", "md", "description", "readme"]:
            try:
                with open(path, encoding="utf-8", errors="ignore") as fh:
                    content = fh.read()
                    if "flag" in content.lower() or len(content) < 2000:
                        self.hints.append(content)
            except:
                pass
        # zip 压缩包
        elif ext in [".zip", ".tar", ".gz", ".bz2", ".xz", ".7z"]:
            self._extract_archive_hints(path)

    def _extract_archive_hints(self, path: str):
        """解压压缩包，扫描内部文件"""
        try:
            tmp = tempfile.mkdtemp(prefix="ctf_archive_")
            with zipfile.ZipFile(path) as z:
                z.extractall(tmp)
            for root, _, files in os.walk(tmp):
                for f in files:
                    fp = os.path.join(root, f)
                    try:
                        if b"flag" in open(fp, "rb").read(4096).lower():
                            self.hints.append(f"[{path}] 内含 flag 关键词: {f}")
                    except:
                        pass
        except Exception as e:
            pass

    def _detect_challenge_type(self):
        """根据扫描结果判断题目类型"""
        if self.elf and self.dockerfile:
            self.challenge_type = "pwn_docker"
        elif self.elf and self.libc:
            self.challenge_type = "pwn_static"
        elif self.elf:
            self.challenge_type = "pwn_local"
        elif any(f.endswith((".php", ".py", ".js", ".jsp")) for f in self.web_files):
            self.challenge_type = "web"
        elif self.dockerfile:
            self.challenge_type = "misc_docker"
        elif self.hints:
            self.challenge_type = "misc"
        log(f"检测到题目类型: {self.challenge_type}", "INFO")

    def _parse_docker(self):
        """解析 Dockerfile 获取端口信息"""
        if not self.dockerfile:
            return
        try:
            with open(self.dockerfile, encoding="utf-8", errors="ignore") as f:
                content = f.read()
            m = re.search(r"EXPOSE\s+(\d+)", content)
            if m:
                self.port = int(m.group(1))
            m2 = re.search(r"ENV\s+PORT\s*[=:]\s*(\d+)", content, re.I)
            if m2:
                self.port = int(m2.group(1))
            # 尝试从 docker-compose 获取端口
            if self.docker_compose:
                try:
                    with open(self.docker_compose, encoding="utf-8", errors="ignore") as f:
                        dcompose = f.read()
                    ports = re.findall(r"- ['\"]?(\d+)['\"]?:", dcompose)
                    if ports:
                        self.port = int(ports[0])
                except:
                    pass
        except Exception as e:
            log(f"Docker 解析失败: {e}", "WARN")

    def _get_binary_info(self):
        """获取二进制文件信息"""
        if not self.elf:
            return
        try:
            r = subprocess.run(
                ["file", self.elf],
                capture_output=True, text=True, timeout=10
            )
            self.binary_info = r.stdout.strip()
            arch_match = re.search(r"(x86[-_]64|x86|ARM|aarch64|i386|i686|mips)", self.binary_info, re.I)
            if arch_match:
                self.binary_arch = arch_match.group(1).lower()
        except:
            pass
        # checksec
        try:
            cs = subprocess.run(
                ["checksec", "--format=json", "--file=" + self.elf],
                capture_output=True, text=True, timeout=10
            )
            if cs.stdout:
                self.binary_info += "\n[CHECKSEC]\n" + cs.stdout[:2000]
        except:
            try:
                cs = subprocess.run(
                    ["file", self.elf],
                    capture_output=True, text=True, timeout=10
                )
                self.binary_info += "\n" + cs.stdout
            except:
                pass

    def _get_source_code(self):
        """读取源码文件"""
        for fpath in self.web_files[:10]:  # 最多10个文件
            try:
                with open(fpath, encoding="utf-8", errors="ignore") as f:
                    content = f.read()
                rel = os.path.relpath(fpath, self.dir)
                self.source_files.append({"path": rel, "content": content[:15000]})
            except:
                pass

    def get_report(self) -> str:
        """生成分析报告，供 Claude 使用"""
        r = []
        r.append(f"题目目录: {self.dir}")
        r.append(f"题目类型: {self.challenge_type}")
        r.append(f"服务端口: {self.port}")
        if self.dockerfile:
            r.append(f"Dockerfile: {os.path.relpath(self.dockerfile, self.dir)}")
        if self.docker_compose:
            r.append(f"docker-compose: {os.path.relpath(self.docker_compose, self.dir)}")
        if self.elf:
            r.append(f"ELF 文件: {os.path.relpath(self.elf, self.dir)}")
            r.append(f"  文件信息: {self.binary_info[:300]}")
        if self.libc:
            r.append(f"libc: {os.path.relpath(self.libc, self.dir)}")
        if self.ld:
            r.append(f"ld: {os.path.relpath(self.ld, self.dir)}")
        if self.web_files:
            r.append(f"\n--- 源码文件 ({len(self.web_files)} 个) ---")
            for sf in self.source_files:
                r.append(f"\n[{sf['path']}]\n{sf['content'][:3000]}")
        if self.hints:
            r.append(f"\n--- 提示信息 ---")
            for h in self.hints[:5]:
                r.append(h[:500])
        return "\n".join(r)


# ==================== Claude AI 接口 ====================
class ClaudeBrain:
    """Claude API 调用封装"""

    def __init__(self, api_key: str = ""):
        key = api_key or CLAUDE_API_KEY
        base_url = CLAUDE_BASE_URL or "https://api.anthropic.com"
        self.api_format = CLAUDE_API_FORMAT
        self.model = CLAUDE_MODEL
        self.max_tokens = CLAUDE_MAX_TOKENS
        self.base_url = base_url
        self.key = key

        if self.api_format == "openai":
            # OpenAI 兼容格式（中转站）
            headers = {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {key}"
            }
        else:
            # Anthropic 原生格式
            headers = {
                "Content-Type": "application/json",
                "x-api-key": key,
                "anthropic-version": "2024-02-29"
            }

        self.client = httpx.Client(
            base_url=base_url,
            headers=headers,
            timeout=180,
            trust_env=False,
        )

    def ask(self, prompt: str, system: str = "") -> str:
        """向 Claude 提问，返回文本响应（自动适配 OpenAI 兼容格式和中转站）"""
        try:
            if self.api_format == "openai":
                # OpenAI 兼容格式（OneAPI / NewAPI / GoProxy 等中转站）
                messages = []
                if system:
                    messages.append({"role": "system", "content": system})
                messages.append({"role": "user", "content": prompt})
                payload = {
                    "model": self.model,
                    "messages": messages,
                    "max_tokens": self.max_tokens,
                    "temperature": 0.3,
                }
                resp = self.client.post("/v1/chat/completions", json=payload)
                resp.raise_for_status()
                result = resp.json()
                return result["choices"][0]["message"]["content"]

            else:
                # Anthropic 原生格式（官方 API）
                messages = []
                if system:
                    messages.append({"role": "assistant", "content": system})
                messages.append({"role": "user", "content": prompt})
                payload = {
                    "model": self.model,
                    "messages": messages,
                    "max_tokens": self.max_tokens,
                }
                if system:
                    payload["system"] = system
                resp = self.client.post("/v1/messages", json=payload)
                resp.raise_for_status()
                result = resp.json()
                return result["content"][0]["text"]

        except httpx.HTTPStatusError as e:
            try:
                err_body = e.response.json()
                return f"[HTTP {e.response.status_code}] {err_body.get('error', {}).get('message', e.response.text[:300])}"
            except:
                return f"[HTTP {e.response.status_code}] {e.response.text[:300]}"
        except Exception as e:
            return f"[API错误] {str(e)}"

    def extract_code(self, text: str) -> str:
        """从 Claude 回复中提取代码"""
        for pat in [
            re.compile(r"```python\s*(.*?)\s*```", re.DOTALL),
            re.compile(r"```py\s*(.*?)\s*```", re.DOTALL),
            re.compile(r"```python3\s*(.*?)\s*```", re.DOTALL),
            re.compile(r"```\s*(.*?)\s*```", re.DOTALL),
        ]:
            m = pat.search(text)
            if m:
                return m.group(1).strip()
        return text

    def gen_exp_prompt(self, report: str) -> str:
        """生成 PWN EXP 的 prompt"""
        return f"""你是 CTF PWN 题目专家。请为以下题目生成可直接运行的 Python EXP（使用 pwntools）。

要求：
1. 直接输出完整 Python 代码，包含 `from pwn import *` 等所有导入
2. 连接目标 127.0.0.1:{{port}}，利用漏洞获取 flag
3. flag 通常在 /home/*/flag 或当前目录的 flag 文件，或通过 pipe/io 打印
4. 代码可以直接运行（python exp.py）
5. 使用 context(arch='{{arch}}', os='linux') 设置正确的架构
6. 如果有 libc 版本泄漏，计算 libc base 并调用 system('/bin/sh')
7. 在关键步骤加上注释

题目信息：
{report}

请只输出代码，不要输出其他解释文字："""

    def gen_web_exp_prompt(self, report: str) -> str:
        """生成 Web EXP 的 prompt"""
        return f"""你是 CTF Web 安全专家。请为以下题目生成可直接运行的 Python EXP。

要求：
1. 直接输出完整 Python 代码，使用 requests 库
2. 连接目标 127.0.0.1:{{port}}
3. 自动探测并利用漏洞获取 flag
4. 输出 flag 格式: flag{{...}}
5. flag 可能在 response body/header/cookies 中

注意：{{dns_hint}}

题目信息：
{report}

请只输出代码，不要输出其他解释文字："""


# ==================== Docker 环境管理器 ====================
class DockerManager:
    """管理 CTF 题目 Docker 容器"""

    def __init__(self):
        self.container_id: str = ""
        self.port: int = 80
        self.image_name: str = ""
        self.status: str = "idle"

    def build_and_run(self, dockerfile_dir: str, port: int = 80, name: str = "") -> Dict[str, Any]:
        """构建并运行 Docker 容器"""
        self.port = port
        self.image_name = name or f"ctf_challenge_{int(time.time())}"

        try:
            # 构建镜像
            log(f"开始构建 Docker 镜像: {self.image_name}", "INFO")
            build = subprocess.run(
                ["docker", "build", "-t", self.image_name, "-f", "Dockerfile", "."],
                cwd=dockerfile_dir,
                capture_output=True, text=True, timeout=600
            )
            if build.returncode != 0:
                return {"status": "error", "message": f"构建失败:\n{build.stderr[-1000:]}"}

            log(f"镜像构建成功: {self.image_name}", "INFO")

            # 分配宿主机端口
            host_port = self._allocate_port()

            # 运行容器
            run = subprocess.run(
                [
                    "docker", "run", "-d",
                    "-p", f"{host_port}:{port}",
                    "--name", f"ctf_{int(time.time())}",
                    self.image_name
                ],
                capture_output=True, text=True, timeout=30
            )
            if run.returncode != 0:
                return {"status": "error", "message": f"启动失败:\n{run.stderr[-500:]}"}

            self.container_id = run.stdout.strip()
            self.status = "running"

            # 等待服务就绪
            time.sleep(5)
            return {
                "status": "success",
                "container_id": self.container_id,
                "host_port": host_port,
                "target_port": port,
                "url": f"http://127.0.0.1:{host_port}",
                "target": f"127.0.0.1:{host_port}"
            }
        except subprocess.TimeoutExpired:
            return {"status": "error", "message": "Docker 操作超时（构建超过10分钟）"}
        except Exception as e:
            return {"status": "error", "message": str(e)}

    def _allocate_port(self) -> int:
        """分配一个空闲的宿主机端口"""
        import socket
        for _ in range(100):
            p = DOCKER_PORT_RANGE_START + (int(time.time() * 1000) % (DOCKER_PORT_RANGE_END - DOCKER_PORT_RANGE_START))
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                if s.connect_ex(("127.0.0.1", p)) != 0:
                    return p
            time.sleep(0.1)
        return DOCKER_PORT_RANGE_START

    def stop(self):
        """停止并删除容器"""
        if self.container_id:
            try:
                subprocess.run(["docker", "stop", self.container_id], timeout=30, capture_output=True)
                subprocess.run(["docker", "rm", "-f", self.container_id], timeout=30, capture_output=True)
            except:
                pass
        self.status = "stopped"


# ==================== CTFd 提交器 ====================
class CTFdSubmitter:
    """自动提交 flag 到 CTFd 平台"""

    def __init__(self, url: str = "", token: str = ""):
        self.url = url or CTFD_URL
        self.token = token or CTFD_TOKEN
        self.session = httpx.Client(timeout=30, trust_env=False)
        self.logged_in = False

        if not self.url or not self.token:
            log("CTFd 未配置，跳过自动提交", "WARN")

    def submit(self, flag: str, challenge_id: Optional[str] = None) -> Dict[str, Any]:
        """提交 flag"""
        if not self.url or self.url == "https://your-ctfd-platform.com":
            return {"status": "skipped", "message": "CTFd 未配置"}

        if not flag:
            return {"status": "error", "message": "无 flag 可提交"}

        headers = {"Authorization": f"Token {self.token}", "Content-Type": "application/json"}

        try:
            payload = {"submission": flag}
            if challenge_id:
                payload["challenge_id"] = int(challenge_id)

            resp = self.session.post(
                f"{self.url}/api/v1/challenges/attempt",
                json=payload,
                headers=headers
            )
            result = resp.json()
            if result.get("data", {}).get("correct"):
                log(f"🎯 提交成功！Flag: {flag}", "INFO")
                return {"status": "correct", "message": "答案正确！得分！"}
            elif result.get("success") is False and result.get("data", {}).get("message"):
                return {"status": "incorrect", "message": result["data"]["message"]}
            else:
                return {"status": "unknown", "response": str(result)[:200]}
        except httpx.HTTPStatusError as e:
            return {"status": "error", "message": f"HTTP {e.response.status_code}: {e.response.text[:200]}"}
        except Exception as e:
            return {"status": "error", "message": str(e)}

    def get_challenge_id(self, flag_prefix: str = "") -> Optional[str]:
        """通过 flag 找到 challenge_id（模糊匹配）"""
        headers = {"Authorization": f"Token {self.token}"}
        try:
            resp = self.session.get(f"{self.url}/api/v1/challenges", headers=headers, timeout=30)
            data = resp.json()
            for chal in data.get("data", []):
                if flag_prefix and flag_prefix.lower() in str(chal).lower():
                    return str(chal["id"])
        except:
            pass
        return None


# ==================== EXP 运行器 ====================
class EXPRunner:
    """安全运行 EXP 并提取 flag"""

    @staticmethod
    def run(code: str, target: str, timeout: int = 60) -> Dict[str, Any]:
        """运行 EXP，返回结果和 flag"""
        # 写临时文件
        fd, fn = tempfile.mkstemp(suffix=".py", prefix="exp_")
        with os.fdopen(fd, "w") as f:
            f.write(code)
        os.chmod(fn, 0o755)

        # 替换占位符
        port = target.split(":")[-1] if ":" in target else "80"
        code = code.replace("{{port}}", port).replace("{port}", port)
        with open(fn, "w") as f:
            f.write(code)

        log(f"运行 EXP: python {fn} -> {target}", "INFO")

        try:
            env = os.environ.copy()
            env["PWNLIB_NOTCACHED"] = "1"
            env["PWNLIB_SILENCE"] = "1"
            result = subprocess.run(
                ["python3", fn],
                capture_output=True, text=True, timeout=timeout,
                cwd=os.path.dirname(fn) or ".",
                env=env
            )
            output = result.stdout + result.stderr

            # 提取 flag
            flag = None
            flag_match = re.search(r"flag\{[\w\-{}]+}", output, re.I)
            if flag_match:
                flag = flag_match.group(0)
            elif "flag{" in output.lower():
                m = re.search(r"(flag\{[^}\n]{5,100}\})", output, re.I)
                if m:
                    flag = m.group(1)

            return {
                "status": "success" if flag else ("error" if result.returncode != 0 else "no_flag"),
                "output": output[:5000],
                "flag": flag,
                "returncode": result.returncode
            }
        except subprocess.TimeoutExpired:
            return {"status": "timeout", "output": "EXP 运行超时", "flag": None}
        except Exception as e:
            return {"status": "error", "output": str(e), "flag": None}
        finally:
            try:
                os.unlink(fn)
            except:
                pass


# ==================== 战斗机器人主类 ====================
class CTFBattleBot:
    """
    CTF 全自动战斗机器人
    ====================
    完整流程无人值守：
    1. 导入题目目录
    2. 自动分析漏洞类型
    3. 启动 Docker 环境（如有）
    4. AI 生成 EXP
    5. 运行 EXP 打靶
    6. 提取 flag
    7. 自动提交 CTFd
    """

    def __init__(self, api_key: str = "", base_url: str = "", model: str = ""):
        self.api_key = api_key or CLAUDE_API_KEY
        self.base_url = base_url or CLAUDE_BASE_URL or "http://218.244.139.160"
        self.model = model or CLAUDE_MODEL or "claude-sonnet-4-6"
        self.scanner = DirScanner()
        self.docker = DockerManager()
        self.submit = CTFdSubmitter()
        self.runner = EXPRunner()

        self.dir: str = ""
        self.target: str = ""
        self.exp_code: str = ""
        self.flag: str = ""
        self.challenge_id: Optional[str] = None
        self.step_results: List[Dict[str, Any]] = []

        # 回调函数（用于前端进度通知）
        self.on_step: Optional[Callable] = None
        self.on_flag_found: Optional[Callable] = None
        self.on_error: Optional[Callable] = None

    def set_callbacks(self,
                      on_step: Optional[Callable] = None,
                      on_flag_found: Optional[Callable] = None,
                      on_error: Optional[Callable] = None):
        """设置回调函数"""
        self.on_step = on_step
        self.on_flag_found = on_flag_found
        self.on_error = on_error

    def _emit(self, event: str, data: Any):
        """触发回调"""
        if event == "step" and self.on_step:
            self.on_step(data)
        elif event == "flag" and self.on_flag_found:
            self.on_flag_found(data)
        elif event == "error" and self.on_error:
            self.on_error(data)

    # ---- 步骤1：扫描目录 ----
    def step_scan(self, folder: str) -> Dict[str, Any]:
        log("=" * 50, "INFO")
        log("步骤1: 扫描题目目录", "INFO")
        try:
            self.scanner.scan(folder)
            self.dir = folder
            report = self.scanner.get_report()
            self._emit("step", {"step": 1, "status": "success", "message": f"类型: {self.scanner.challenge_type}", "report": report})
            return {"status": "success", "report": report, "type": self.scanner.challenge_type}
        except Exception as e:
            return {"status": "error", "message": str(e)}

    # ---- 步骤2：启动环境 ----
    def step_start_env(self) -> Dict[str, Any]:
        log("步骤2: 启动 Docker 环境", "INFO")
        if not AUTO_START_DOCKER:
            msg = "AUTO_START_DOCKER=False，跳过"
            log(msg, "WARN")
            return {"status": "skipped", "message": msg}

        if not self.scanner.dockerfile:
            msg = "无 Dockerfile，跳过"
            log(msg, "WARN")
            return {"status": "skipped", "message": msg}

        docker_dir = os.path.dirname(self.scanner.dockerfile)
        result = self.docker.build_and_run(docker_dir, self.scanner.port)
        if result.get("status") == "success":
            self.target = result["target"]
            self._emit("step", {"step": 2, "status": "success", "target": self.target})
            log(f"环境启动成功: {self.target}", "INFO")
            return result
        else:
            self._emit("step", {"step": 2, "status": "error", "message": result.get("message", "未知错误")})
            return result

    # ---- 步骤3：生成 EXP ----
    def step_gen_exp(self) -> Dict[str, Any]:
        log("步骤3: AI 生成 EXP", "INFO")
        if not self.api_key:
            return {"status": "error", "message": "Claude API Key 未配置"}

        try:
            brain = ClaudeBrain(self.api_key)
            brain.base_url = self.base_url
            brain.api_format = "openai"
            brain.model = self.model
            report = self.scanner.get_report()

            if self.scanner.challenge_type.startswith("pwn"):
                prompt = brain.gen_exp_prompt(report)
                arch = "amd64"
                if "aarch64" in self.scanner.binary_arch:
                    arch = "aarch64"
                elif "i386" in self.scanner.binary_arch or "i686" in self.scanner.binary_arch:
                    arch = "i386"
                prompt = prompt.replace("{{arch}}", arch)
                prompt = prompt.replace("{arch}", arch)
            else:
                dns_hint = ""
                if DNS_LOG_DOMAIN:
                    dns_hint = f"可用 DNS log: http://{DNS_LOG_DOMAIN}/?t="
                prompt = brain.gen_web_exp_prompt(report).replace("{{dns_hint}}", dns_hint)
                # Web 题目端口
                prompt = prompt.replace("{{port}}", str(self.scanner.port))
                prompt = prompt.replace("{port}", str(self.scanner.port))

            ai_response = brain.ask(prompt)
            self.exp_code = brain.extract_code(ai_response)

            if not self.exp_code or len(self.exp_code) < 50:
                return {"status": "error", "message": f"Claude 未返回有效代码: {ai_response[:500]}"}

            log(f"EXP 生成成功，长度 {len(self.exp_code)} 字节", "INFO")
            self._emit("step", {"step": 3, "status": "success", "code_length": len(self.exp_code)})
            return {"status": "success", "code": self.exp_code, "ai_response": ai_response}

        except Exception as e:
            log(f"EXP 生成失败: {e}", "ERROR")
            return {"status": "error", "message": str(e)}

    # ---- 步骤4：运行打靶 ----
    def step_run_exp(self) -> Dict[str, Any]:
        log("步骤4: 运行 EXP", "INFO")
        if not self.exp_code:
            return {"status": "error", "message": "无 EXP 代码"}

        # 如果 target 为空，尝试从环境变量或默认端口获取
        target = self.target or f"127.0.0.1:{self.scanner.port}"
        result = self.runner.run(self.exp_code, target)
        if result.get("flag"):
            self.flag = result["flag"]
            self._emit("flag", {"flag": self.flag, "output": result.get("output", "")[:500]})
            log(f"🎯 找到 Flag: {self.flag}", "INFO")
        self._emit("step", {"step": 4, **result})
        return result

    # ---- 步骤5：提交 flag ----
    def step_submit(self) -> Dict[str, Any]:
        log("步骤5: 提交 flag", "INFO")
        if not AUTO_SUBMIT_FLAG:
            msg = "AUTO_SUBMIT_FLAG=False，跳过提交"
            log(msg, "WARN")
            return {"status": "skipped", "message": msg}

        if not self.flag:
            return {"status": "error", "message": "无 flag 可提交"}

        # 尝试找到 challenge_id
        if not self.challenge_id and self.submit.url and self.submit.token:
            time.sleep(AUTO_SUBMIT_DELAY)
            self.challenge_id = self.submit.get_challenge_id(self.flag)

        result = self.submit.submit(self.flag, self.challenge_id)
        log(f"提交结果: {result}", "INFO")
        return result

    # ---- 全自动一条龙 ----
    def full_auto(self, folder: str) -> Dict[str, Any]:
        """一键全自动执行所有步骤"""
        log("🔥 全自动战斗开始！", "INFO")
        results = {}

        # 1. 扫描
        r = self.step_scan(folder)
        if r.get("status") == "error":
            return {"status": "error", "step": 1, "message": r.get("message")}
        results["scan"] = r

        # 2. 启动环境（跳过则设置 target）
        r = self.step_start_env()
        if r.get("status") == "error":
            return {"status": "error", "step": 2, "message": r.get("message")}
        results["env"] = r
        if r.get("status") == "skipped" and not self.target:
            # 尝试本地端口
            if self.scanner.port:
                self.target = f"127.0.0.1:{self.scanner.port}"

        # 3. 生成 EXP
        r = self.step_gen_exp()
        if r.get("status") == "error":
            return {"status": "error", "step": 3, "message": r.get("message")}
        results["exp"] = r

        # 4. 运行 EXP
        r = self.step_run_exp()
        results["run"] = r
        if r.get("status") == "error":
            return {"status": "error", "step": 4, "message": r.get("message")}

        # 5. 提交
        if r.get("flag"):
            r2 = self.step_submit()
            results["submit"] = r2
            return {
                "status": "success",
                "flag": self.flag,
                "submit_result": r2.get("status"),
                "all_results": results
            }
        else:
            return {
                "status": "no_flag",
                "flag": None,
                "run_output": r.get("output", ""),
                "all_results": results
            }

    def cleanup(self):
        """清理环境"""
        self.docker.stop()
