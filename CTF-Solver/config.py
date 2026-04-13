#!/usr/bin/env python3
"""
CTF-Solver 配置文件
===================
所有敏感配置（API密钥、平台URL等）都放在这里
不要提交此文件到公开仓库！
"""

import os
from pathlib import Path

BASE_DIR = Path(__file__).parent

# ==================== Claude AI 配置 ====================
# 中转站 API 地址
CLAUDE_BASE_URL = os.getenv("CLAUDE_BASE_URL", "http://218.244.139.160")

# 中转站 API Key
CLAUDE_API_KEY = os.getenv("CLAUDE_API_KEY", "sk-s7klNln434QgXabBc1WpcC4HHQuTVEKJakxbB2hWH4EJ6roY")

# API 格式（大多数中转站都用 openai 格式）
# openai  = /v1/chat/completions  ← 大多数中转（OneAPI/NewAPI/GoProxy）
# anthropic = /v1/messages       ← 官方 Anthropic API
CLAUDE_API_FORMAT = os.getenv("CLAUDE_API_FORMAT", "openai")

# 中转站支持的模型名（请在中转站后台确认）
# claude-sonnet-4-6 对应 Claude Sonnet 4 / Opus 4
CLAUDE_MODEL = os.getenv("CLAUDE_MODEL", "claude-sonnet-4-6")

# 最大 tokens
CLAUDE_MAX_TOKENS = int(os.getenv("CLAUDE_MAX_TOKENS", "8192"))

# ==================== CTFd 平台配置 ====================
CTFD_URL = os.getenv("CTFD_URL", "https://your-ctfd-platform.com")
CTFD_TOKEN = os.getenv("CTFD_TOKEN", "")
CTFD_USERNAME = os.getenv("CTFD_USERNAME", "")
CTFD_PASSWORD = os.getenv("CTFD_PASSWORD", "")

# ==================== DNS/外带配置 ====================
DNS_LOG_TOKEN = os.getenv("DNS_LOG_TOKEN", "")
DNS_LOG_DOMAIN = os.getenv("DNS_LOG_DOMAIN", "")

# ==================== 自动化开关 ====================
AUTO_START_DOCKER = os.getenv("AUTO_START_DOCKER", "true").lower() == "true"
AUTO_SUBMIT_FLAG = os.getenv("AUTO_SUBMIT_FLAG", "true").lower() == "true"
AUTO_SUBMIT_DELAY = int(os.getenv("AUTO_SUBMIT_DELAY", "3"))

# ==================== Docker 配置 ====================
DOCKER_PORT_RANGE_START = int(os.getenv("DOCKER_PORT_RANGE_START", "10000"))
DOCKER_PORT_RANGE_END = int(os.getenv("DOCKER_PORT_RANGE_END", "60000"))

# ==================== 日志配置 ====================
LOG_FILE = str(BASE_DIR / "battle_bot.log")
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")

# ==================== MCP 工具服务器 ====================
# MCP 服务器地址（本地 CTF MCP Server）
MCP_SERVER_URL = os.getenv("MCP_SERVER_URL", "http://localhost:8097")
