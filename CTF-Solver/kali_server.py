from flask import Flask, render_template_string, request, jsonify
import subprocess
import base64
import urllib.parse
import socket

# Flask 服务
app = Flask(__name__)

# 精美前端页面（纯HTML/CSS/JS，无外部依赖）
WEB_PAGE = """
<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <title>CTF-Solver | 渗透测试工具箱</title>
    <link rel="icon" href="https://cdn-icons-png.flaticon.com/512/1146/1146869.png" />
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
            font-family: 'Segoe UI', Roboto, Oxygen, Ubuntu, Cantarell, sans-serif;
        }
        body {
            background: #0f172a;
            color: #f1f5f9;
            min-height: 100vh;
            padding: 30px 20px;
        }
        .container {
            max-width: 1100px;
            margin: 0 auto;
        }
        .header {
            text-align: center;
            margin-bottom: 40px;
        }
        .header h1 {
            font-size: 42px;
            background: linear-gradient(90deg, #38bdf8, #818cf8);
            -webkit-background-clip: text;
            color: transparent;
        }
        .header p {
            color: #94a3b8;
            font-size: 16px;
        }
        .card {
            background: #1e293b;
            border-radius: 16px;
            padding: 24px;
            margin-bottom: 24px;
            box-shadow: 0 8px 30px rgba(0,0,0,0.3);
            border: 1px solid #334155;
        }
        .card h2 {
            font-size: 20px;
            margin-bottom: 16px;
            color: #e2e8f0;
            display: flex;
            align-items: center;
            gap: 8px;
        }
        .card h2:before {
            content: "●";
            color: #38bdf8;
        }
        input, textarea, select {
            width: 100%;
            padding: 14px 16px;
            border-radius: 10px;
            border: none;
            background: #273449;
            color: white;
            font-size: 15px;
            margin-bottom: 12px;
            outline: none;
        }
        button {
            padding: 12px 20px;
            border-radius: 10px;
            border: none;
            background: linear-gradient(90deg, #38bdf8, #818cf8);
            color: white;
            font-weight: bold;
            cursor: pointer;
            transition: 0.2s;
        }
        button:hover {
            opacity: 0.9;
            transform: translateY(-1px);
        }
        .result {
            margin-top: 16px;
            padding: 16px;
            background: #0f172a;
            border-radius: 10px;
            font-family: monospace;
            font-size: 14px;
            white-space: pre-wrap;
            max-height: 380px;
            overflow-y: auto;
            color: #a5f3fc;
        }
        .grid {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 20px;
        }
        @media (max-width: 768px) {
            .grid { grid-template-columns: 1fr; }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🧠 CTF-Solver 渗透测试工具箱</h1>
            <p>一键执行扫描、命令、解码、爆破，快速拿下 Flag</p>
        </div>

        <!-- 命令执行 -->
        <div class="card">
            <h2>🔧 系统命令执行</h2>
            <input id="cmd" placeholder="例如：ls -la / cat flag.txt / find / -name flag">
            <button onclick="runCmd()">执行命令</button>
            <div id="cmdResult" class="result"></div>
        </div>

        <div class="grid">
            <!-- 端口扫描 -->
            <div class="card">
                <h2>🔍 端口扫描</h2>
                <input id="scanTarget" placeholder="目标IP：例如 127.0.0.1">
                <button onclick="runScan()">开始扫描</button>
                <div id="scanResult" class="result"></div>
            </div>

            <!-- 目录爆破 -->
            <div class="card">
                <h2>📂 目录爆破</h2>
                <input id="dirUrl" placeholder="目标URL：http://192.168.x.x">
                <button onclick="runDirb()">开始爆破</button>
                <div id="dirResult" class="result"></div>
            </div>

            <!-- 编码解码 -->
            <div class="card">
                <h2>🔐 编码/解码</h2>
                <select id="decodeType">
                    <option value="base64">Base64</option>
                    <option value="hex">Hex</option>
                    <option value="url">URL</option>
                    <option value="rot13">ROT13</option>
                </select>
                <input id="decodeData" placeholder="输入编码字符串">
                <button onclick="runDecode()">解码</button>
                <div id="decodeResult" class="result"></div>
            </div>

            <!-- 快速查Flag -->
            <div class="card">
                <h2>🚩 一键搜索Flag</h2>
                <button onclick="findFlag()">自动搜索 Flag</button>
                <div id="flagResult" class="result"></div>
            </div>
        </div>
    </div>

    <script>
        async function runCmd() {
            let cmd = document.getElementById('cmd').value;
            let res = await fetch('/api/cmd', {
                method: 'POST', headers:{'Content-Type':'application/json'},
                body: JSON.stringify({cmd})
            });
            document.getElementById('cmdResult').innerText = (await res.json()).output;
        }

        async function runScan() {
            let target = document.getElementById('scanTarget').value;
            let res = await fetch('/api/scan', {
                method: 'POST', headers:{'Content-Type':'application/json'},
                body: JSON.stringify({target})
            });
            document.getElementById('scanResult').innerText = (await res.json()).output;
        }

        async function runDirb() {
            let url = document.getElementById('dirUrl').value;
            let res = await fetch('/api/dirb', {
                method: 'POST', headers:{'Content-Type':'application/json'},
                body: JSON.stringify({url})
            });
            document.getElementById('dirResult').innerText = (await res.json()).output;
        }

        async function runDecode() {
            let type = document.getElementById('decodeType').value;
            let data = document.getElementById('decodeData').value;
            let res = await fetch('/api/decode', {
                method: 'POST', headers:{'Content-Type':'application/json'},
                body: JSON.stringify({type, data})
            });
            document.getElementById('decodeResult').innerText = (await res.json()).result;
        }

        async function findFlag() {
            let res = await fetch('/api/find_flag', { method:'POST' });
            document.getElementById('flagResult').innerText = (await res.json()).output;
        }
    </script>
</body>
</html>
"""

# 首页 → 直接显示Web页面
@app.route('/')
def index():
    return render_template_string(WEB_PAGE)

# 命令执行
@app.route('/api/cmd', methods=['POST'])
def api_cmd():
    cmd = request.json.get('cmd', '')
    try:
        output = subprocess.check_output(cmd, shell=True, stderr=subprocess.STDOUT, timeout=15, text=True)
    except Exception as e:
        output = str(e)
    return jsonify({'output': output})

# 端口扫描
@app.route('/api/scan', methods=['POST'])
def api_scan():
    target = request.json.get('target', '')
    res = ""
    for port in [21,22,80,443,8080,3306,5432,139,445,8888]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            if s.connect_ex((target, port)) == 0:
                res += f"✅ 开放端口：{port}\n"
            s.close()
        except:
            pass
    return jsonify({'output': res if res else "未发现开放端口"})

# 简易目录爆破
@app.route('/api/dirb', methods=['POST'])
def api_dirb():
    url = request.json.get('url', '').strip('/')
    paths = ['admin', 'login', 'flag', 'shell', 'index.php', 'robots.txt', '.git', 'config.php', 'backup']
    res = ""
    import requests
    for p in paths:
        try:
            r = requests.get(f"{url}/{p}", timeout=2)
            if r.status_code in [200,403,401]:
                res += f"📂 {p} | 状态码：{r.status_code}\n"
        except:
            pass
    return jsonify({'output': res if res else "未找到目录"})

# 解码
@app.route('/api/decode', methods=['POST'])
def api_decode():
    t = request.json.get('type')
    d = request.json.get('data', '')
    try:
        if t == 'base64': r = base64.b64decode(d).decode('utf-8', errors='replace')
        elif t == 'hex': r = bytes.fromhex(d).decode('utf-8', errors='replace')
        elif t == 'url': r = urllib.parse.unquote(d)
        elif t == 'rot13': r = d.translate(str.maketrans('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz','NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm'))
        else: r = '不支持'
    except: r = '解码失败'
    return jsonify({'result': r})

# 自动找flag
@app.route('/api/find_flag', methods=['POST'])
def find_flag():
    try:
        out = subprocess.check_output('find / -name "flag*" 2>/dev/null | head -10', shell=True, text=True, timeout=10)
        if out:
            return jsonify({'output': out})
    except:
        pass
    return jsonify({'output': '未找到flag'})

# 启动
if __name__ == '__main__':
    print("🚀 CTF-Solver Web 界面已启动")
    app.run(host='0.0.0.0', port=5001, debug=False)