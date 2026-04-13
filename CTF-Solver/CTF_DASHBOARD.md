# CTF-Solver v2.0 功能增强说明

## 🆕 新增功能

### 1. 精美 Web 控制台 (`ctf_dashboard.py`)

全新的赛博朋克风格 Web 界面，完全对齐截图设计：

#### 界面特性
- 🌑 **深色赛博风格** — 纯 CSS 实现，零外部依赖
- ⚡ **实时 WebSocket** — 任务状态实时推送
- 📊 **统计仪表盘** — 总览所有关键指标
- 🎯 **赛区进度卡片** — 四大赛区独立追踪
- 📋 **任务管理表格** — 完整生命周期管理
- 🔧 **工具面板** — 8大安全工具快速调用
- 🚩 **Flag 提交** — 一键提交，实时反馈
- 📜 **实时日志流** — 所有操作一目了然

#### 页面模块

**总览仪表盘**
```
┌─────────────────────────────────────────────────────────┐
│  🛡️ CTF-Solver                                         │
├─────────────────────────────────────────────────────────┤
│  ┌────────┐ ┌────────┐ ┌────────┐ ┌────────┐           │
│  │ 🎯 12  │ │ ✅ 8   │ │ ⚡ 2   │ │ ⭐ 850 │           │
│  │总题目数│ │ 已攻克 │ │ 进行中 │ │ 当前得分│           │
│  └────────┘ └────────┘ └────────┘ └────────┘           │
│                                                         │
│  赛区进度                                              │
│  ┌──────────────┐ ┌──────────────┐                     │
│  │ 🌐 洞见·虚实  │ │ ⚔️ 执刃·循迹 │                     │
│  │ ████████ 100%│ │ ████░░░░ 50%│                     │
│  │ 4/4 已攻克   │ │ 2/4 已攻克   │                     │
│  └──────────────┘ └──────────────┘                     │
│                                                         │
│  提交 Flag                                              │
│  [ 输入 Flag...                              ] [提交]   │
│                                                         │
│  实时日志                                              │
│  17:25:01 🚀 开始执行: nmap                            │
│  17:25:05 ✨ 发现开放端口: 22, 80, 443                 │
└─────────────────────────────────────────────────────────┘
```

**工具面板** (8大工具)
- 🔍 Nmap 端口扫描
- 📂 Gobuster 目录爆破
- 💉 SQLMap 注入检测
- 💻 命令执行
- 🔐 编码/解码
- 🔓 Hashcat 密码破解
- ⚙️ Checksec 二进制分析
- 🎨 隐写分析

### 2. 完整工具库 (`src/my_server/ctf_tools.py`)

#### 工具分类

**🏹 Recon (侦察)**
| 工具 | 功能 | 命令示例 |
|------|------|----------|
| Nmap | 端口扫描 | `nmap -sV -sC target` |
| Masscan | 高速扫描 | `masscan -p1-10000 target` |
| Gobuster | 目录枚举 | `gobuster dir -u url` |
| DIRB | Web 扫描 | `dirb http://target` |
| Enum4linux | SMB 枚举 | `enum4linux -a target` |

**🌐 Web 安全**
| 工具 | 功能 | 命令示例 |
|------|------|----------|
| SQLMap | SQL注入 | `sqlmap -u url --batch` |
| Nikto | 漏洞扫描 | `nikto -h url` |
| WPScan | WP扫描 | `wpscan --url url` |
| FFUF | 模糊测试 | `ffuf -u url/FUZZ` |

**⚔️ Pwn (二进制漏洞)**
| 工具 | 功能 | 命令示例 |
|------|------|----------|
| Checksec | 安全检查 | `checksec --file=bin` |
| ROPgadget | Gadget搜索 | `ROPgadget --binary bin` |
| OneGadget | Libc利用 | `one_gadget libc.so` |
| Pwntools | 脚本生成 | 生成利用代码 |

**🔐 Crypto (密码学)**
| 工具 | 功能 | 命令示例 |
|------|------|----------|
| RsaCtfTool | RSA攻击 | `rsactftool -n n -e e -c c` |
| Hashcat | 密码破解 | `hashcat -m 0 hash wordlist` |
| John | Hash破解 | `john hash.txt` |
| SageMath | 数学分析 | RSA解密脚本 |

**🔍 Forensics (取证)**
| 工具 | 功能 | 命令示例 |
|------|------|----------|
| Volatility | 内存分析 | `vol -f mem.dmp windows.pslist` |
| Binwalk | 文件分析 | `binwalk file.bin` |
| Foremost | 文件恢复 | `foremost -o out file` |
| Steghide | 隐写分析 | `steghide extract -sf img.jpg` |
| Exiftool | 元数据 | `exiftool file` |

**🔄 Reverse (逆向)**
| 工具 | 功能 | 命令示例 |
|------|------|----------|
| Radare2 | 逆向框架 | `r2 binary` |
| Ghidra | 反编译 | headless 分析 |
| Objdump | 反汇编 | `objdump -d binary` |

**🎮 Misc (杂项)**
| 工具 | 功能 |
|------|------|
| CyberChef | 多编码解码 |
| QRCode | 二维码处理 |

### 3. API 接口

#### 任务管理
```bash
# 获取所有任务
GET /api/tasks

# 创建任务
POST /api/tasks
{
  "name": "SQL注入练习",
  "category": "web",
  "difficulty": "medium",
  "target": "http://target.com",
  "flag": "flag{xxx}",
  "points": 100
}

# 更新任务
PUT /api/tasks/{id}

# 删除任务
DELETE /api/tasks/{id}

# 暂停/恢复/中止
POST /api/tasks/{id}/pause
POST /api/tasks/{id}/resume
POST /api/tasks/{id}/cancel
```

#### Flag 提交
```bash
POST /api/submit
{
  "flag": "flag{58c9abd7aae83c49c2b269f9373c3d90}"
}

# 响应
{
  "correct": true,
  "challenge": {...},
  "message": "✅ 正确! +100分"
}
```

#### 赛区管理
```bash
GET /api/areas                    # 获取所有赛区
POST /api/areas                   # 创建新赛区
GET /api/areas/{name}/stats      # 赛区详细统计
```

#### 工具执行
```bash
POST /api/tools/execute
{
  "tool": "nmap",
  "target": "192.168.1.1",
  "args": {"scan_type": "-sV"}
}

GET /api/tools/{task_id}/output    # 获取工具输出
```

#### 统计
```bash
GET /api/stats
{
  "total_challenges": 12,
  "solved_challenges": 8,
  "running_tasks": 2,
  "total_points": 850,
  "by_category": [...]
}
```

### 4. WebSocket 事件

```javascript
// 连接
socket.on('connect', () => console.log('已连接'));

// 任务更新
socket.on('task_update', (data) => {
  console.log('任务状态:', data.status);
});

// Flag 捕获
socket.on('flag_captured', (data) => {
  console.log('🎉 Flag捕获:', data.name);
  showNotification(`+${data.points}分`);
});

// 批量更新
socket.on('batch_update', (data) => {
  console.log('批量操作完成');
});
```

## 🚀 快速启动

### 方式一：Web 控制台
```bash
cd /Applications/CTF-Solver
python3 ctf_dashboard.py --port 5001
# 访问 http://localhost:5001
```

### 方式二：API 服务
```bash
python3 ctf_dashboard.py --host 0.0.0.0 --port 5001
```

### 方式三：MCP 集成
```bash
# 配置 Claude Desktop
# 添加到 ~/.config/Claude/claude_desktop_config.json
{
  "mcpServers": {
    "ctf_solver": {
      "command": "python3",
      "args": [
        "/Applications/CTF-Solver/src/my_server/mcp_server.py",
        "--server", "http://localhost:5001"
      ]
    }
  }
}
```

## 📁 项目结构

```
CTF-Solver/
├── ctf_dashboard.py          # Web 控制台 (新增)
├── kali_server.py            # 原有 API 服务
├── templates/
│   └── dashboard.html        # 前端页面 (新增)
├── static/
│   ├── css/
│   └── js/
├── src/my_server/
│   ├── mcp_server.py        # MCP 服务
│   └── ctf_tools.py         # 工具库 (新增)
├── sessions/                 # 会话目录
├── workspaces/               # 工作目录
├── ctf_data.db              # SQLite 数据库
└── CTF_DASHBOARD.md         # 本文档
```

## ⚙️ 配置说明

### 环境变量
```bash
export CTF_WORKSPACE="/path/to/workspace"
export CTF_DB_PATH="/path/to/ctf_data.db"
export CTF_PORT=5001
```

### 数据库
默认使用 SQLite，可切换为 PostgreSQL：
```python
# 修改 ctf_dashboard.py 中的 init_db()
conn = sqlite3.connect("postgresql://user:pass@host/db")
```

## 🎯 使用示例

### Web 界面操作
1. 打开 http://localhost:5001
2. 点击「新建任务」创建 CTF 题目
3. 在工具面板选择对应工具执行
4. 提交 Flag 获取分数
5. 查看实时日志追踪进度

### API 操作
```bash
# 创建任务
curl -X POST http://localhost:5001/api/tasks \
  -H "Content-Type: application/json" \
  -d '{"name":"Web注入","category":"web","flag":"flag{test}","points":100}'

# 提交 Flag
curl -X POST http://localhost:5001/api/submit \
  -H "Content-Type: application/json" \
  -d '{"flag":"flag{test}"}'

# 查看统计
curl http://localhost:5001/api/stats
```

## 🔮 未来规划

- [ ] AI 辅助解题 (集成 GPT/Claude)
- [ ] 团队协作系统
- [ ] 自动化 Flag 监控
- [ ] Docker 容器管理
- [ ] CTF 平台对接 (CTFHub, CTFshow)
- [ ] 移动端适配
- [ ] 告警通知集成 (钉钉/飞书)

## 📜 许可证

MIT License - 与原项目一致

## 🙏 致谢

- 原始项目: [MCP-Kali-Server](https://github.com/Wh0am123/MCP-Kali-Server)
- 设计灵感: 夕 Ling-Xi 自主渗透测试智能体
