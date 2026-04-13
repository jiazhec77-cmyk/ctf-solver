# -*- coding: utf-8 -*-
"""
CTF 编码解码器 - 多重嵌套一键解码
支持: base64/base32/base16/base85, hex, url, rot13/47, html, unicode, utf-7, ascii85, uuencode, 摩尔斯, 核心价值观, 栅栏, 培根, QQ拼音/键盘密码
"""

import base64
import binascii
import html
import re
import string
import subprocess
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from skills.base import BaseSkill, SkillCommand, SkillInfo


# ─────────────────────────────────────────────
# 摩尔斯电码
# ─────────────────────────────────────────────
MORSE_CODE = {
    'A': '.-', 'B': '-...', 'C': '-.-.', 'D': '-..', 'E': '.',
    'F': '..-.', 'G': '--.', 'H': '....', 'I': '..', 'J': '.---',
    'K': '-.-', 'L': '.-..', 'M': '--', 'N': '-.', 'O': '---',
    'P': '.--.', 'Q': '--.-', 'R': '.-.', 'S': '...', 'T': '-',
    'U': '..-', 'V': '...-', 'W': '.--', 'X': '-..-', 'Y': '-.--',
    'Z': '--..', '0': '-----', '1': '.----', '2': '..---', '3': '...--',
    '4': '....-', '5': '.....', '6': '-....', '7': '--...', '8': '---..',
    '9': '----.', '.': '.-.-.-', ',': '--..--', '?': '..--..',
    "'": '.----.', '!': '-.-.--', '/': '-..-.', '(': '-.--.',
    ')': '-.--.-', '&': '.-...', ':': '---...', ';': '-.-.-.',
    '=': '-...-', '+': '.-.-.', '-': '-....-', '_': '..--.-',
    '"': '.-..-.', '$': '...-..-', '@': '.--.-.'
}
MORSE_REVERSE = {v: k for k, v in MORSE_CODE.items()}

# ─────────────────────────────────────────────
# 核心价值观映射
# ─────────────────────────────────────────────
CORE_VALUES = [
    "富强", "民主", "文明", "和谐", "自由", "平等", "公正", "法治",
    "爱国", "敬业", "诚信", "友善"
]

# 社会主义核心价值观（24字）
SOCIALIST_CORE_VALUES = {
    "富强": "1", "民主": "2", "文明": "3", "和谐": "4",
    "自由": "5", "平等": "6", "公正": "7", "法治": "8",
    "爱国": "9", "敬业": "10", "诚信": "11", "友善": "12",
    # 双向映射（支持数字->汉字）
    "1": "富强", "2": "民主", "3": "文明", "4": "和谐",
    "5": "自由", "6": "平等", "7": "公正", "8": "法治",
    "9": "爱国", "10": "敬业", "11": "诚信", "12": "友善",
}

# ─────────────────────────────────────────────
# 辅助函数
# ─────────────────────────────────────────────
def is_printable_ascii(s: str, threshold: float = 0.85) -> bool:
    """判断字符串是否主要是可打印ASCII字符"""
    if not s:
        return False
    printable = sum(1 for c in s if c in string.printable)
    return (printable / len(s)) >= threshold

def is_likely_text(s: str) -> bool:
    """判断字符串是否像有意义文本"""
    if not s or len(s) < 2:
        return False
    # 去掉空白
    stripped = s.strip()
    if not stripped:
        return False
    # 检查是否全是可打印字符（允许空格、换行、标点）
    printable_chars = string.printable + '\n\r\t'
    non_printable = sum(1 for c in stripped if c not in printable_chars)
    if non_printable / len(stripped) > 0.1:
        return False
    # 排除纯数字/纯符号
    alpha_count = sum(1 for c in stripped if c.isalpha())
    if alpha_count < 2:
        return False
    return True

def is_likely_encoded(s: str) -> bool:
    """判断字符串是否可能是编码内容（严格，避免rot循环）"""
    stripped = s.strip()
    if not stripped:
        return False
    # Base64特征：全是标准base64字符（允许=填充）
    b64_chars = set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=')
    if len(stripped) >= 4 and all(c in b64_chars for c in stripped) and stripped.endswith('=='):
        return True
    if len(stripped) >= 4 and all(c in b64_chars - {'='} for c in stripped) and stripped.count('=') <= 2:
        # 没有padding但全是base64字符
        pass
    # Hex特征
    if len(stripped) % 2 == 0 and all(c in '0123456789abcdefABCDEF' for c in stripped):
        return True
    # URL编码特征
    if '%' in s and re.search(r'%[0-9a-fA-F]{2}', s):
        return True
    # 摩尔斯电码特征（只有 .- / 空格）
    if re.match(r'^[\.\-/\s]+$', stripped):
        return True
    # HTML实体
    if '&' in s and (';' in s or re.search(r'&[a-zA-Z]+;', s)):
        return True
    # Unicode转义
    if re.search(r'\\u[0-9a-fA-F]{4}', s) or re.search(r'\\x[0-9a-fA-F]{2}', s):
        return True
    return False


# ─────────────────────────────────────────────
# 各编码解码器
# ─────────────────────────────────────────────
class EncodingRegistry:
    """编码解码注册表"""

    def __init__(self):
        self._decoders: Dict[str, callable] = {}
        self._encoders: Dict[str, callable] = {}
        self._register_all()

    def _register_all(self):
        # Base64
        self.register('base64', self._do_base64_decode, self._do_base64_encode)
        self.register('base32', self._do_base32_decode, self._do_base32_encode)
        self.register('base16', self._do_base16_decode, self._do_base16_encode)
        self.register('base85', self._do_base85_decode, self._do_base85_encode)
        # Hex
        self.register('hex', self._do_hex_decode, self._do_hex_encode)
        # URL
        self.register('url', self._do_url_decode, self._do_url_encode)
        # ROT
        self.register('rot13', self._do_rot13_decode, self._do_rot13_encode)
        self.register('rot47', self._do_rot47_decode, self._do_rot47_encode)
        # HTML
        self.register('html', self._do_html_decode, self._do_html_encode)
        # Unicode
        self.register('unicode', self._do_unicode_decode, self._do_unicode_encode)
        self.register('utf7', self._do_utf7_decode, self._do_utf7_encode)
        # Ascii85
        self.register('ascii85', self._do_ascii85_decode, self._do_ascii85_encode)
        # UUencode
        self.register('uuencode', self._do_uuencode_decode, self._do_uuencode_encode)
        # 摩尔斯
        self.register('morse', self._do_morse_decode, self._do_morse_encode)
        # 核心价值观
        self.register('core_values', self._do_core_values_decode, self._do_core_values_encode)
        # 社会主义核心价值观
        self.register('socialist_core', self._do_socialist_core_decode, self._do_socialist_core_encode)
        # 栅栏密码
        self.register('rail_fence', self._do_rail_fence_decode, self._do_rail_fence_encode)
        # 培根密码
        self.register('bacon', self._do_bacon_decode, self._do_bacon_encode)
        # QQ拼音
        self.register('qqpinyin', self._do_qqpinyin_decode, lambda x: x)
        # 键盘密码
        self.register('keyboard', self._do_keyboard_decode, lambda x: x)

    def register(self, name: str, decoder: callable, encoder: callable):
        self._decoders[name] = decoder
        self._encoders[name] = encoder

    def get_methods(self) -> List[str]:
        return list(self._decoders.keys())

    def decode(self, name: str, data: str) -> Optional[str]:
        decoder = self._decoders.get(name)
        if decoder:
            try:
                return decoder(data)
            except Exception:
                return None
        return None

    def encode(self, name: str, data: str) -> Optional[str]:
        encoder = self._encoders.get(name)
        if encoder:
            try:
                return encoder(data)
            except Exception:
                return None
        return None

    # ── Base64 ──
    @staticmethod
    def _do_base64_decode(data: str) -> str:
        data = data.strip().replace('\n', '').replace(' ', '')
        return base64.b64decode(data).decode('utf-8', errors='replace')

    @staticmethod
    def _do_base64_encode(data: str) -> str:
        return base64.b64encode(data.encode('utf-8')).decode('ascii')

    @staticmethod
    def _do_base32_decode(data: str) -> str:
        data = data.strip().upper().replace(' ', '')
        return base64.b32decode(data).decode('utf-8', errors='replace')

    @staticmethod
    def _do_base32_encode(data: str) -> str:
        return base64.b32encode(data.encode('utf-8')).decode('ascii')

    @staticmethod
    def _do_base16_decode(data: str) -> str:
        data = data.strip().replace(' ', '')
        return base64.b16decode(data).decode('utf-8', errors='replace')

    @staticmethod
    def _do_base16_encode(data: str) -> str:
        return base64.b16encode(data.encode('utf-8')).decode('ascii')

    @staticmethod
    def _do_base85_decode(data: str) -> str:
        data = data.strip()
        return base64.b85decode(data).decode('utf-8', errors='replace')

    @staticmethod
    def _do_base85_encode(data: str) -> str:
        return base64.b85encode(data.encode('utf-8')).decode('ascii')

    # ── Hex ──
    @staticmethod
    def _do_hex_decode(data: str) -> str:
        data = data.strip().replace(' ', '').replace('0x', '').replace('0X', '')
        return bytes.fromhex(data).decode('utf-8', errors='replace')

    @staticmethod
    def _do_hex_encode(data: str) -> str:
        return data.encode('utf-8').hex()

    # ── URL ──
    @staticmethod
    def _do_url_decode(data: str) -> str:
        return urllib.parse.unquote(data)

    @staticmethod
    def _do_url_encode(data: str) -> str:
        return urllib.parse.quote(data)

    # ── ROT13 ──
    @staticmethod
    def _do_rot13_decode(data: str) -> str:
        return data.translate(str.maketrans(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "NOPQRSTUVWXYZABCDEFGHIJKLMNopqrstuvwxyzabcdefghijklm"
        ))

    @staticmethod
    def _do_rot13_encode(data: str) -> str:
        return data.translate(str.maketrans(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "NOPQRSTUVWXYZABCDEFGHIJKLMNopqrstuvwxyzabcdefghijklm"
        ))

    # ── ROT47 ──
    @staticmethod
    def _do_rot47_decode(data: str) -> str:
        def rot47_char(c):
            code = ord(c)
            if 33 <= code <= 126:
                return chr(33 + ((code - 33 + 47) % 94))
            return c
        return ''.join(rot47_char(c) for c in data)

    @staticmethod
    def _do_rot47_encode(data: str) -> str:
        def rot47_char(c):
            code = ord(c)
            if 33 <= code <= 126:
                return chr(33 + ((code - 33 + 47) % 94))
            return c
        return ''.join(rot47_char(c) for c in data)

    # ── HTML ──
    @staticmethod
    def _do_html_decode(data: str) -> str:
        return html.unescape(data)

    @staticmethod
    def _do_html_encode(data: str) -> str:
        return html.escape(data)

    # ── Unicode ──
    @staticmethod
    def _do_unicode_decode(data: str) -> str:
        # \\uXXXX 格式
        result = re.sub(r'\\u([0-9a-fA-F]{4})', lambda m: chr(int(m.group(1), 16)), data)
        # \\xXX 格式
        result = re.sub(r'\\x([0-9a-fA-F]{2})', lambda m: chr(int(m.group(1), 16)), result)
        return result

    @staticmethod
    def _do_unicode_encode(data: str) -> str:
        return ''.join(f'\\u{ord(c):04x}' for c in data)

    # ── UTF-7 ──
    @staticmethod
    def _do_utf7_decode(data: str) -> str:
        import codecs
        try:
            return codecs.decode(data, 'utf-7')
        except Exception:
            return data

    @staticmethod
    def _do_utf7_encode(data: str) -> str:
        import codecs
        return codecs.encode(data.encode('utf-7'), 'utf-7').decode('ascii')

    # ── Ascii85 ──
    @staticmethod
    def _do_ascii85_decode(data: str) -> str:
        import base64 as _b64
        data = data.strip()
        try:
            return _b64.a85decode(data).decode('utf-8', errors='replace')
        except Exception:
            return data

    @staticmethod
    def _do_ascii85_encode(data: str) -> str:
        import base64 as _b64
        return _b64.a85encode(data.encode('utf-8')).decode('ascii')

    # ── UUencode ──
    @staticmethod
    def _do_uuencode_decode(data: str) -> str:
        try:
            import io, uu
            bio = io.BytesIO()
            uu.decode(io.BytesIO(data.encode('utf-8')), bio)
            return bio.getvalue().decode('utf-8', errors='replace')
        except Exception:
            return data

    @staticmethod
    def _do_uuencode_encode(data: str) -> str:
        import io, uu
        bio_in = io.BytesIO(data.encode('utf-8'))
        bio_out = io.BytesIO()
        uu.encode(bio_in, bio_out, name='/dev/stdout')
        return bio_out.getvalue().decode('ascii')

    # ── 摩尔斯 ──
    @staticmethod
    def _do_morse_decode(data: str) -> str:
        result = []
        words = data.strip().split('       ')  # 单词间7空格
        for word in words:
            parts = word.split(' ')
            for part in parts:
                part = part.strip()
                if part in MORSE_REVERSE:
                    result.append(MORSE_REVERSE[part])
                elif part == '':
                    result.append(' ')
            result.append(' ')
        joined = ''.join(result).strip()
        # 合并多余空格
        return re.sub(r' +', ' ', joined)

    @staticmethod
    def _do_morse_encode(data: str) -> str:
        result = []
        for c in data.upper():
            if c in MORSE_CODE:
                result.append(MORSE_CODE[c])
            elif c == ' ':
                result.append('/')
        return ' '.join(result)

    # ── 核心价值观解码 ──
    @staticmethod
    def _do_core_values_decode(data: str) -> str:
        result = []
        for c in data:
            if c in CORE_VALUES:
                result.append(str(CORE_VALUES.index(c) + 1))
            else:
                result.append(c)
        return ''.join(result)

    @staticmethod
    def _do_core_values_encode(data: str) -> str:
        result = []
        for c in data:
            if c.isdigit():
                idx = int(c) - 1
                if 0 <= idx < len(CORE_VALUES):
                    result.append(CORE_VALUES[idx])
            else:
                result.append(c)
        return ''.join(result)

    # ── 社会主义核心价值观解码 ──
    @staticmethod
    def _do_socialist_core_decode(data: str) -> str:
        """支持 富强民主文明和谐自由平等公正法治爱国敬业诚信友善 12个关键词解码"""
        # 尝试用空格/标点分词
        result = []
        remaining = data
        while remaining:
            matched = False
            # 先匹配最长关键词
            for k in sorted(SOCIALIST_CORE_VALUES.keys(), key=len, reverse=True):
                if remaining.startswith(k) and k not in [str(i) for i in range(1, 13)]:
                    # 关键词映射
                    val = SOCIALIST_CORE_VALUES.get(k)
                    if val and val.isdigit():
                        result.append(val)
                    remaining = remaining[len(k):]
                    matched = True
                    break
            if not matched:
                remaining = remaining[1:]
        return ''.join(result)

    @staticmethod
    def _do_socialist_core_encode(data: str) -> str:
        result = []
        for c in data:
            if c.isdigit():
                val = SOCIALIST_CORE_VALUES.get(c)
                if val and not val.isdigit():
                    result.append(val)
            else:
                result.append(c)
        return ''.join(result)

    # ── 栅栏密码 ──
    @staticmethod
    def _do_rail_fence_decode(data: str) -> str:
        """栅栏解密：尝试不同的栏数"""
        data = re.sub(r'[^a-zA-Z]', '', data.upper())
        results = {}
        for rails in range(2, min(len(data), 20) + 1):
            results[rails] = _rail_fence_decode(data, rails)
        return '\n'.join(f'Rails={k}: {v}' for k, v in results.items())

    @staticmethod
    def _do_rail_fence_encode(data: str) -> str:
        return _rail_fence_encode(data, 3)  # 默认3栏

    # ── 培根密码 ──
    @staticmethod
    def _do_bacon_decode(data: str) -> str:
        """AB型培根密码解码"""
        data = re.sub(r'[^ABab\s]', '', data.upper().replace('A', '0').replace('B', '1'))
        # 也支持AB直接映射
        data_ab = re.sub(r'[^ABab\s]', '', data)
        if data_ab:
            return _bacon_decode(data_ab)
        return _bacon_decode(data.replace('0', 'A').replace('1', 'B'))

    @staticmethod
    def _do_bacon_encode(data: str) -> str:
        return _bacon_encode(data)

    # ── QQ拼音 ──
    @staticmethod
    def _do_qqpinyin_decode(data: str) -> str:
        """QQ拼音九键键盘密码: 数字映射到拼音首字母"""
        # 数字->拼音首字母映射
        pinyin_map = {
            '2': 'ABC', '3': 'DEF', '4': 'GHI', '5': 'JKL',
            '6': 'MNO', '7': 'PQRS', '8': 'TUV', '9': 'WXYZ'
        }
        reverse_map = {}
        for k, v in pinyin_map.items():
            for c in v:
                reverse_map[c] = k

        result = []
        for c in data.upper():
            if c in reverse_map:
                result.append(reverse_map[c])
            else:
                result.append(c)
        return ''.join(result)

    # ── 键盘密码 ──
    @staticmethod
    def _do_keyboard_decode(data: str) -> str:
        """键盘位置密码：符号映射到字母"""
        # 键盘映射
        keyboard_map = {
            '1': '`~', '2': '!@', '3': '#$', '4': '%^', '5': '&*',
            '6': '(', '7': ')', '8': '-', '9': '=', '0': '+_',
            'q': '1', 'w': '2', 'e': '3', 'r': '4', 't': '5',
            'y': '6', 'u': '7', 'i': '8', 'o': '9', 'p': '0',
            'a': '!@', 's': '#$', 'd': '%^', 'f': '&*', 'g': '(', 'h': ')',
            'j': '-_', 'k': '=+', 'l': '[', 'z': '!', 'x': '@', 'c': '#',
            'v': '$', 'b': '%', 'n': '^', 'm': '&',
        }
        reverse_keyboard = {}
        for k, v in keyboard_map.items():
            for c in v:
                if c not in reverse_keyboard:
                    reverse_keyboard[c] = []
                reverse_keyboard[c].append(k)

        result = []
        for c in data.lower():
            if c in reverse_keyboard:
                result.append(reverse_keyboard[c][0])
            else:
                result.append(c)
        return ''.join(result)


def _rail_fence_decode(cipher: str, rails: int) -> str:
    """栅栏解密核心"""
    if rails < 2 or not cipher:
        return cipher
    # 构建解密栅栏
    length = len(cipher)
    # 计算每栏长度
    fence = [[] for _ in range(rails)]
    rail = 0
    direction = 1
    for c in cipher:
        fence[rail].append(c)
        rail += direction
        if rail == 0 or rail == rails - 1:
            direction = -direction if rail > 0 else 1

    # 按列读取
    result = []
    for r in fence:
        result.extend(r)
    return ''.join(result)


def _rail_fence_encode(text: str, rails: int) -> str:
    """栅栏加密"""
    if rails < 2:
        return text
    fence = [[] for _ in range(rails)]
    rail = 0
    direction = 1
    for c in text:
        fence[rail].append(c)
        rail += direction
        if rail == 0 or rail == rails - 1:
            direction *= -1
    return ''.join(''.join(r) for r in fence)


BACON_TABLE = {
    'AAAAA': 'A', 'AAAAB': 'B', 'AAABA': 'C', 'AAABB': 'D', 'AABAA': 'E',
    'AABAB': 'F', 'AABBA': 'G', 'AABBB': 'H', 'ABAAA': 'I', 'ABAAB': 'J',
    'ABABA': 'K', 'ABABB': 'L', 'ABBAA': 'M', 'ABBAB': 'N', 'ABBBA': 'O',
    'ABBBB': 'P', 'BAAAA': 'Q', 'BAAAB': 'R', 'BAABA': 'S', 'BAABB': 'T',
    'BABAA': 'U', 'BABAB': 'V', 'BABBA': 'W', 'BABBB': 'X', 'BBAAA': 'Y',
    'BBAAB': 'Z'
}


def _bacon_decode(data: str) -> str:
    """培根密码解码"""
    data = re.sub(r'[^ABab]', '', data.upper())
    result = []
    for i in range(0, len(data) - 4, 5):
        chunk = data[i:i+5]
        if chunk in BACON_TABLE:
            result.append(BACON_TABLE[chunk])
        else:
            result.append('?')
    return ''.join(result)


def _bacon_encode(text: str) -> str:
    """培根密码编码"""
    reverse_bacon = {v: k for k, v in BACON_TABLE.items()}
    result = []
    for c in text.upper():
        if c in reverse_bacon:
            result.append(reverse_bacon[c])
    return ' '.join(result)


# ─────────────────────────────────────────────
# EncoderDecoder Skill
# ─────────────────────────────────────────────
class EncoderDecoder(BaseSkill):
    """CTF 编码解码器 Skill"""

    skill_info = SkillInfo(
        name="编码解码器",
        description="支持多种编码格式的多重嵌套一键解码工具",
        category="encoder",
        version="1.0.0",
        tags=[
            "base64", "base32", "base16", "base85", "hex", "rot13", "rot47",
            "url", "unicode", "utf7", "html", "ascii85", "uuencode",
            "摩尔斯", "核心价值观", "社会主义核心价值观",
            "rail_fence", "bacon", "qqpinyin", "keyboard",
        ],
        examples=[
            {"cmd": "auto_decode", "input": "SGVsbG8gV29ybGQ=", "desc": "自动检测并递归解码base64"},
            {"cmd": "decode", "input": "base64:SGVsbG8=", "desc": "指定base64解码"},
            {"cmd": "encode", "input": "Hello", "desc": "指定base64编码"},
        ]
    )

    commands = [
        SkillCommand(
            name="auto_decode",
            description="一键递归解码：自动尝试所有解码方式，递归处理嵌套编码",
            command="auto_decode",
            args=[{"name": "data", "type": "string", "required": True, "description": "要解码的密文"}],
            requires_input=True,
        ),
        SkillCommand(
            name="decode",
            description="指定编码类型进行解码",
            command="decode",
            args=[
                {"name": "data", "type": "string", "required": True, "description": "要解码的密文"},
                {"name": "method", "type": "string", "required": True, "description": "解码方法"},
            ],
            requires_input=True,
        ),
        SkillCommand(
            name="encode",
            description="指定编码类型进行编码",
            command="encode",
            args=[
                {"name": "data", "type": "string", "required": True, "description": "要编码的明文"},
                {"name": "method", "type": "string", "required": True, "description": "编码方法"},
            ],
            requires_input=True,
        ),
        SkillCommand(
            name="list_methods",
            description="列出所有支持的编码/解码方法",
            command="list_methods",
            args=[],
            requires_input=False,
        ),
    ]

    def __init__(self):
        self.registry = EncodingRegistry()
        # 所有解码器名称（优先级从高到低，用于auto_decode尝试顺序）
        self.decoder_priority = [
            'base64', 'base32', 'base16', 'base85',
            'hex', 'url', 'rot13', 'rot47', 'html',
            'unicode', 'utf7', 'ascii85', 'uuencode',
            'morse', 'core_values', 'socialist_core',
            'rail_fence', 'bacon', 'qqpinyin', 'keyboard',
        ]

    def validate_input(self, command_name: str, **kwargs) -> Tuple[bool, Optional[str]]:
        if command_name in ('auto_decode', 'decode', 'encode'):
            data = kwargs.get('data', '')
            if not data:
                return False, "data 参数不能为空"
        if command_name in ('decode', 'encode'):
            method = kwargs.get('method', '')
            if not method:
                return False, "method 参数不能为空"
            if method not in self.registry.get_methods():
                return False, f"不支持的编码方法: {method}，可用: {', '.join(self.registry.get_methods())}"
        return True, None

    def execute(self, command_name: str, **kwargs) -> Dict[str, Any]:
        if command_name == 'auto_decode':
            return self._auto_decode(kwargs.get('data', ''))
        elif command_name == 'decode':
            return self._decode(kwargs.get('data', ''), kwargs.get('method', ''))
        elif command_name == 'encode':
            return self._encode(kwargs.get('data', ''), kwargs.get('method', ''))
        elif command_name == 'list_methods':
            return self._list_methods()
        else:
            return {"error": f"未知命令: {command_name}"}

    def get_commands(self) -> List[SkillCommand]:
        return self.commands

    def _auto_decode(self, data: str) -> Dict[str, Any]:
        """一键递归解码：尝试所有解码器，递归处理嵌套编码"""
        if not data:
            return {"error": "输入为空"}

        chain = [data]
        current = data
        max_depth = 20  # 最大递归深度，防止死循环
        seen = set()   # 记录已出现的结果，避免循环

        for depth in range(max_depth):
            found_next = False

            # 按优先级尝试所有解码器
            for method in self.decoder_priority:
                decoded = self.registry.decode(method, current)
                if decoded and decoded != current:
                    # 检查是否循环
                    if decoded in seen:
                        continue
                    seen.add(decoded)

                    # 避免 rot13/rot47 互转死循环
                    if method in ('rot13', 'rot47') and depth > 0:
                        # rot13/rot47 第二次出现就跳过
                        if chain and (chain[-1].startswith('[rot13]') or chain[-1].startswith('[rot47]')):
                            continue

                    # 判断是否像有意义文本（优先）
                    if is_likely_text(decoded):
                        chain.append(f"[{method}] {decoded}")
                        current = decoded
                        found_next = True
                        break
                    # 判断是否是另一种编码（次优先）
                    elif is_likely_encoded(decoded):
                        chain.append(f"[{method}] {decoded}")
                        current = decoded
                        found_next = True
                        break

            if not found_next:
                break

        return {
            "method": "auto_decode",
            "original": chain[0],
            "chain": chain,
            "depth": len(chain) - 1,
            "final_result": chain[-1] if chain else data,
        }

    def _decode(self, data: str, method: str) -> Dict[str, Any]:
        if not data:
            return {"error": "输入为空"}
        result = self.registry.decode(method, data)
        if result is None:
            return {"error": f"解码失败: {method}"}
        return {
            "method": method,
            "input": data,
            "output": result,
        }

    def _encode(self, data: str, method: str) -> Dict[str, Any]:
        if not data:
            return {"error": "输入为空"}
        result = self.registry.encode(method, data)
        if result is None:
            return {"error": f"编码失败: {method}"}
        return {
            "method": method,
            "input": data,
            "output": result,
        }

    def _list_methods(self) -> Dict[str, Any]:
        methods = self.registry.get_methods()
        categories = {
            "base系列": ['base64', 'base32', 'base16', 'base85'],
            "其他编码": ['hex', 'url', 'rot13', 'rot47'],
            "Web相关": ['html', 'unicode', 'utf7', 'ascii85', 'uuencode'],
            "古典密码": ['morse', 'core_values', 'socialist_core', 'rail_fence', 'bacon'],
            "键盘密码": ['qqpinyin', 'keyboard'],
        }
        return {
            "total": len(methods),
            "methods": methods,
            "categories": categories,
        }
