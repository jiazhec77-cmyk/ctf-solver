#!/usr/bin/env python3
"""
CTF-Solver 智能解码器模块
=====================
支持自动检测编码类型、递归多级解码、自定义编码组合
"""

import base64
import binascii
import codecs
import html
import json
import math
import re
import urllib.parse
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Tuple


class EncodingType(Enum):
    """编码类型枚举"""
    BASE64 = "base64"
    BASE32 = "base32"
    BASE85 = "base85"
    BASE16 = "base16"
    HEX = "hex"
    ROT13 = "rot13"
    URL = "url"
    UNICODE_ESCAPE = "unicode_escape"
    UUENCODE = "uuencode"
    MORSE = "morse"
    BINARY = "binary"
    OCTAL = "octal"
    DECIMAL_ASCII = "decimal_ascii"
    JWT = "jwt"
    HTML_ENTITIES = "html_entities"
    ASCII85 = "ascii85"
    B16 = "b16"
    B64_URL = "base64_url"
    REVERSE = "reverse"
    UNKNOWN = "unknown"


@dataclass
class DecodeStep:
    """解码步骤"""
    step: int
    encoding: str
    original: str
    decoded: str
    confidence: float = 1.0
    error: Optional[str] = None


@dataclass
class DecodeResult:
    """解码结果"""
    success: bool
    original_input: str
    final_result: str
    steps: List[DecodeStep] = field(default_factory=list)
    detected_encoding: Optional[str] = None
    total_layers: int = 0
    layers_data: Dict[int, str] = field(default_factory=dict)


class MorseCode:
    """莫尔斯电码编解码器"""
    
    MORSE_TO_TEXT = {
        '.-': 'A', '-...': 'B', '-.-.': 'C', '-..': 'D', '.': 'E',
        '..-.': 'F', '--.': 'G', '....': 'H', '..': 'I', '.---': 'J',
        '-.-': 'K', '.-..': 'L', '--': 'M', '-.': 'N', '---': 'O',
        '.--.': 'P', '--.-': 'Q', '.-.': 'R', '...': 'S', '-': 'T',
        '..-': 'U', '...-': 'V', '.--': 'W', '-..-': 'X', '-.--': 'Y',
        '--..': 'Z', '-----': '0', '.----': '1', '..---': '2', '...--': '3',
        '....-': '4', '.....': '5', '-....': '6', '--...': '7', '---..': '8',
        '----.': '9', '/': ' ', '.-.-.-': '.', '--..--': ',', '..--..': '?',
        '.----.': "'", '-.-.--': '!', '-..-.': '/', '-.--.': '(', '-.--.-': ')',
        '.-...': '&', '---...': ':', '-.-.-.': ';', '-...-': '=', '.-.-.': '+',
        '-....-': '-', '..--.-': '_', '.-..-.': '"', '...-..-': '$', '.--.-.': '@',
    }
    
    TEXT_TO_MORSE = {v: k for k, v in MORSE_TO_TEXT.items()}
    
    @classmethod
    def decode(cls, morse_str: str) -> Optional[str]:
        """解码莫尔斯电码"""
        morse_str = morse_str.strip()
        # 替换空格分隔符
        morse_str = morse_str.replace(' ', '/').replace('   ', '/ / ')
        
        parts = morse_str.split('/')
        result = []
        
        for part in parts:
            part = part.strip()
            if not part:
                result.append(' ')
                continue
            
            chars = part.split()
            for char in chars:
                if char in cls.MORSE_TO_TEXT:
                    result.append(cls.MORSE_TO_TEXT[char])
                else:
                    return None
            
            result.append(' ')
        
        return ''.join(result).strip()
    
    @classmethod
    def encode(cls, text: str) -> str:
        """编码为莫尔斯电码"""
        result = []
        for char in text.upper():
            if char in cls.TEXT_TO_MORSE:
                result.append(cls.TEXT_TO_MORSE[char])
            elif char == ' ':
                result.append('/')
            else:
                result.append(char)
        return ' '.join(result)


class IntelligentDecoder:
    """智能解码器 - 支持多级递归解码"""
    
    def __init__(self, max_depth: int = 20):
        self.max_depth = max_depth
        self.decoders: Dict[str, Callable[[str], Optional[str]]] = {
            "base64": self._decode_base64,
            "base32": self._decode_base32,
            "base85": self._decode_base85,
            "hex": self._decode_hex,
            "rot13": self._decode_rot13,
            "url": self._decode_url,
            "unicode_escape": self._decode_unicode_escape,
            "uuencode": self._decode_uuencode,
            "morse": self._decode_morse,
            "binary": self._decode_binary,
            "octal": self._decode_octal,
            "decimal_ascii": self._decode_decimal_ascii,
            "html_entities": self._decode_html_entities,
            "ascii85": self._decode_ascii85,
            "base64_url": self._decode_base64_url,
            "reverse": self._decode_reverse,
        }
        
        self.encoders: Dict[str, Callable[[str], str]] = {
            "base64": lambda x: base64.b64encode(x.encode()).decode(),
            "base32": lambda x: base64.b32encode(x.encode()).decode(),
            "hex": lambda x: x.encode().hex(),
            "rot13": lambda x: codecs.encode(x, 'rot_13'),
            "url": lambda x: urllib.parse.quote(x),
            "binary": lambda x: ' '.join(format(ord(c), '08b') for c in x),
            "octal": lambda x: ' '.join(format(ord(c), '03o') for c in x),
        }
    
    def detect_encoding(self, text: str) -> List[Tuple[str, float]]:
        """自动检测编码类型和置信度"""
        text = text.strip()
        results = []
        
        # Base64 检测
        confidence = self._detect_base64_confidence(text)
        if confidence > 0:
            results.append(("base64", confidence))
        
        # Base32 检测
        confidence = self._detect_base32_confidence(text)
        if confidence > 0:
            results.append(("base32", confidence))
        
        # Hex 检测
        confidence = self._detect_hex_confidence(text)
        if confidence > 0:
            results.append(("hex", confidence))
        
        # Binary 检测
        confidence = self._detect_binary_confidence(text)
        if confidence > 0:
            results.append(("binary", confidence))
        
        # Octal 检测
        confidence = self._detect_octal_confidence(text)
        if confidence > 0:
            results.append(("octal", confidence))
        
        # Decimal ASCII 检测
        confidence = self._detect_decimal_ascii_confidence(text)
        if confidence > 0:
            results.append(("decimal_ascii", confidence))
        
        # ROT13 检测 (简单的凯撒)
        confidence = self._detect_rot13_confidence(text)
        if confidence > 0:
            results.append(("rot13", confidence))
        
        # URL 编码检测
        confidence = self._detect_url_confidence(text)
        if confidence > 0:
            results.append(("url", confidence))
        
        # HTML Entities 检测
        confidence = self._detect_html_entities_confidence(text)
        if confidence > 0:
            results.append(("html_entities", confidence))
        
        # Unicode Escape 检测
        confidence = self._detect_unicode_escape_confidence(text)
        if confidence > 0:
            results.append(("unicode_escape", confidence))
        
        # Morse Code 检测
        confidence = self._detect_morse_confidence(text)
        if confidence > 0:
            results.append(("morse", confidence))
        
        # JWT Token 检测
        if self._is_jwt(text):
            results.append(("jwt", 0.95))
        
        # 按置信度排序
        results.sort(key=lambda x: x[1], reverse=True)
        return results
    
    def decode_recursive(self, data: str, max_layers: int = None) -> DecodeResult:
        """递归解码直到无法继续"""
        if max_layers is None:
            max_layers = self.max_depth
        
        result = DecodeResult(
            success=False,
            original_input=data,
            final_result=data
        )
        
        current = data.strip()
        step_num = 0
        
        for layer in range(max_layers):
            # 检测编码类型
            detected = self.detect_encoding(current)
            
            if not detected:
                result.final_result = current
                result.total_layers = layer
                break
            
            best_encoding, confidence = detected[0]
            result.detected_encoding = best_encoding
            
            # 尝试解码
            decoder = self.decoders.get(best_encoding)
            if not decoder:
                break
            
            try:
                decoded = decoder(current)
                if decoded is None or decoded == current:
                    # 尝试其他可能的编码
                    decoded_this_layer = None
                    for encoding, conf in detected:
                        decoder_fn = self.decoders.get(encoding)
                        if decoder_fn:
                            try:
                                d = decoder_fn(current)
                                if d and d != current:
                                    decoded_this_layer = d
                                    best_encoding = encoding
                                    confidence = conf
                                    break
                            except:
                                continue
                    
                    if decoded_this_layer is None:
                        result.final_result = current
                        result.total_layers = layer
                        break
                    else:
                        decoded = decoded_this_layer
                else:
                    # 清理解码结果
                    decoded = decoded.strip()
                
                step = DecodeStep(
                    step=step_num,
                    encoding=best_encoding,
                    original=current[:100] + ("..." if len(current) > 100 else ""),
                    decoded=decoded[:100] + ("..." if len(decoded) > 100 else ""),
                    confidence=confidence
                )
                result.steps.append(step)
                result.layers_data[layer] = decoded
                
                step_num += 1
                current = decoded
                
            except Exception as e:
                step = DecodeStep(
                    step=step_num,
                    encoding=best_encoding,
                    original=current,
                    decoded="",
                    confidence=confidence,
                    error=str(e)
                )
                result.steps.append(step)
                break
        
        else:
            # 达到最大层数
            result.total_layers = max_layers
        
        result.final_result = current
        result.success = len(result.steps) > 0
        
        return result
    
    def decode_single(self, data: str, encoding: str) -> Tuple[bool, str, Optional[str]]:
        """单层解码"""
        decoder = self.decoders.get(encoding.lower())
        if not decoder:
            return False, data, f"Unknown encoding: {encoding}"
        
        try:
            decoded = decoder(data)
            if decoded is None:
                return False, data, f"Failed to decode as {encoding}"
            return True, decoded, None
        except Exception as e:
            return False, data, str(e)
    
    def decode_custom_order(self, data: str, encoding_order: List[str]) -> DecodeResult:
        """按指定顺序解码"""
        result = DecodeResult(
            success=False,
            original_input=data,
            final_result=data
        )
        
        current = data.strip()
        step_num = 0
        
        for encoding in encoding_order:
            encoding = encoding.strip().lower()
            decoder = self.decoders.get(encoding)
            if not decoder:
                continue
            
            try:
                decoded = decoder(current)
                if decoded is None or decoded == current:
                    continue
                
                step = DecodeStep(
                    step=step_num,
                    encoding=encoding,
                    original=current[:100] + ("..." if len(current) > 100 else ""),
                    decoded=decoded[:100] + ("..." if len(decoded) > 100 else ""),
                    confidence=1.0
                )
                result.steps.append(step)
                result.layers_data[step_num] = decoded
                
                step_num += 1
                current = decoded.strip()
                
            except Exception as e:
                step = DecodeStep(
                    step=step_num,
                    encoding=encoding,
                    original=current,
                    decoded="",
                    confidence=0,
                    error=str(e)
                )
                result.steps.append(step)
                break
        
        result.final_result = current
        result.success = len(result.steps) > 0
        result.total_layers = len(result.steps)
        
        return result
    
    def encode(self, data: str, encoding: str) -> Optional[str]:
        """编码"""
        encoder = self.encoders.get(encoding.lower())
        if encoder:
            try:
                return encoder(data)
            except:
                return None
        return None
    
    # ==================== 各类型解码器实现 ====================
    
    def _decode_base64(self, data: str) -> Optional[str]:
        try:
            # 清理可能的填充问题
            cleaned = data.strip().replace(' ', '')
            missing_padding = len(cleaned) % 4
            if missing_padding:
                cleaned += '=' * (4 - missing_padding)
            
            decoded = base64.b64decode(cleaned)
            return decoded.decode('utf-8', errors='ignore')
        except:
            # 尝试 URL-safe base64
            try:
                decoded = base64.urlsafe_b64decode(cleaned)
                return decoded.decode('utf-8', errors='ignore')
            except:
                return None
    
    def _decode_base32(self, data: str) -> Optional[str]:
        try:
            cleaned = data.strip().upper().replace(' ', '')
            missing_padding = len(cleaned) % 8
            if missing_padding:
                cleaned += '=' * (8 - missing_padding)
            
            decoded = base64.b32decode(cleaned)
            return decoded.decode('utf-8', errors='ignore')
        except:
            return None
    
    def _decode_base85(self, data: str) -> Optional[str]:
        try:
            decoded = base64.b85decode(data.strip())
            return decoded.decode('utf-8', errors='ignore')
        except:
            return None
    
    def _decode_hex(self, data: str) -> Optional[str]:
        try:
            cleaned = data.strip().replace(' ', '').replace('0x', '').replace('0X', '')
            if len(cleaned) % 2 != 0:
                return None
            decoded = bytes.fromhex(cleaned)
            return decoded.decode('utf-8', errors='ignore')
        except:
            return None
    
    def _decode_rot13(self, data: str) -> Optional[str]:
        try:
            return codecs.decode(data, 'rot_13')
        except:
            return None
    
    def _decode_url(self, data: str) -> Optional[str]:
        try:
            return urllib.parse.unquote(data)
        except:
            return None
    
    def _decode_unicode_escape(self, data: str) -> Optional[str]:
        try:
            # 匹配 \uXXXX 或 \xXX 格式
            if re.search(r'\\u[0-9a-fA-F]{4}', data):
                decoded = data.encode('utf-8').decode('unicode_escape')
                return decoded
            return None
        except:
            return None
    
    def _decode_uuencode(self, data: str) -> Optional[str]:
        try:
            return codecs.decode(data.strip(), 'uu')
        except:
            return None
    
    def _decode_morse(self, data: str) -> Optional[str]:
        return MorseCode.decode(data)
    
    def _decode_binary(self, data: str) -> Optional[str]:
        try:
            # 清理二进制字符串
            cleaned = re.sub(r'[^01]', '', data)
            if len(cleaned) < 8:
                return None
            
            # 按 8 位分组
            chars = [cleaned[i:i+8] for i in range(0, len(cleaned), 8)]
            result = []
            for char in chars:
                if len(char) == 8:
                    result.append(chr(int(char, 2)))
            
            return ''.join(result)
        except:
            return None
    
    def _decode_octal(self, data: str) -> Optional[str]:
        try:
            # 匹配八进制数字
            octals = re.findall(r'[0-7]{1,3}', data)
            if len(octals) < 2:
                return None
            
            result = []
            for octal in octals:
                val = int(octal, 8)
                if val < 128:  # ASCII 范围
                    result.append(chr(val))
            
            decoded = ''.join(result)
            # 检查是否产生可读文本
            if sum(c.isprintable() or c.isspace() for c in decoded) / len(decoded) > 0.7:
                return decoded
            return None
        except:
            return None
    
    def _decode_decimal_ascii(self, data: str) -> Optional[str]:
        try:
            # 匹配十进制数字 (ASCII码)
            decimals = re.findall(r'\d{1,3}', data)
            if len(decimals) < 3:
                return None
            
            result = []
            for dec in decimals:
                val = int(dec)
                if 0 <= val <= 127:
                    result.append(chr(val))
            
            decoded = ''.join(result)
            # 检查是否产生可读文本
            readable = sum(1 for c in decoded if c.isprintable() or c.isspace())
            if readable / len(decoded) > 0.8:
                return decoded
            return None
        except:
            return None
    
    def _decode_html_entities(self, data: str) -> Optional[str]:
        try:
            if '&' in data and ';' in data:
                return html.unescape(data)
            return None
        except:
            return None
    
    def _decode_ascii85(self, data: str) -> Optional[str]:
        try:
            decoded = base64.a85decode(data.strip())
            return decoded.decode('utf-8', errors='ignore')
        except:
            return None
    
    def _decode_base64_url(self, data: str) -> Optional[str]:
        try:
            cleaned = data.strip().replace('-', '+').replace('_', '/')
            missing_padding = len(cleaned) % 4
            if missing_padding:
                cleaned += '=' * (4 - missing_padding)
            
            decoded = base64.b64decode(cleaned)
            return decoded.decode('utf-8', errors='ignore')
        except:
            return None
    
    def _decode_reverse(self, data: str) -> Optional[str]:
        return data[::-1]
    
    def _is_jwt(self, data: str) -> bool:
        parts = data.split('.')
        if len(parts) != 3:
            return False
        try:
            import base64
            for part in parts[:2]:
                padding = 4 - len(part) % 4
                if padding < 4:
                    part += '=' * padding
                base64.urlsafe_b64decode(part)
            return True
        except:
            return False
    
    # ==================== 编码检测辅助方法 ====================
    
    def _detect_base64_confidence(self, text: str) -> float:
        if not text:
            return 0
        
        cleaned = text.strip().replace(' ', '').replace('\n', '')
        
        # 检查字符集
        valid_chars = set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=')
        if not all(c in valid_chars for c in cleaned):
            return 0
        
        # 检查长度
        if len(cleaned) < 4:
            return 0
        
        # 尝试解码
        try:
            missing_padding = len(cleaned) % 4
            if missing_padding:
                cleaned += '=' * (4 - missing_padding)
            
            decoded = base64.b64decode(cleaned)
            
            # 检查解码后是否有可读内容
            decoded_str = decoded.decode('utf-8', errors='ignore')
            readable_ratio = sum(c.isprintable() or c.isspace() for c in decoded_str) / max(len(decoded_str), 1)
            
            # 基础分
            confidence = 0.5
            
            # 长度合理加0.2
            if 8 <= len(cleaned) <= 200:
                confidence += 0.2
            
            # 可读性加0.3
            confidence += readable_ratio * 0.3
            
            return min(confidence, 0.95)
        except:
            return 0
    
    def _detect_base32_confidence(self, text: str) -> float:
        if not text:
            return 0
        
        cleaned = text.strip().upper().replace(' ', '').replace('\n', '')
        
        valid_chars = set('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=')
        if not all(c in valid_chars for c in cleaned):
            return 0
        
        try:
            missing_padding = len(cleaned) % 8
            if missing_padding:
                cleaned += '=' * (8 - missing_padding)
            
            decoded = base64.b32decode(cleaned)
            decoded_str = decoded.decode('utf-8', errors='ignore')
            readable_ratio = sum(c.isprintable() or c.isspace() for c in decoded_str) / max(len(decoded_str), 1)
            
            confidence = 0.5 + readable_ratio * 0.3
            return min(confidence, 0.9)
        except:
            return 0
    
    def _detect_hex_confidence(self, text: str) -> float:
        if not text:
            return 0
        
        cleaned = text.strip().replace(' ', '').replace('0x', '').replace('0X', '').replace('\n', '')
        
        if not all(c in '0123456789abcdefABCDEF' for c in cleaned):
            return 0
        
        if len(cleaned) < 4 or len(cleaned) % 2 != 0:
            return 0
        
        try:
            decoded = bytes.fromhex(cleaned)
            decoded_str = decoded.decode('utf-8', errors='ignore')
            
            # 检查是否包含 flag 关键字
            if 'flag' in decoded_str.lower():
                return 0.95
            
            readable_ratio = sum(c.isprintable() or c.isspace() for c in decoded_str) / max(len(decoded_str), 1)
            
            confidence = 0.5 + readable_ratio * 0.3
            return min(confidence, 0.9)
        except:
            return 0
    
    def _detect_binary_confidence(self, text: str) -> float:
        cleaned = re.sub(r'[^01]', '', text)
        
        if len(cleaned) < 16 or len(cleaned) % 8 != 0:
            return 0
        
        try:
            chars = [cleaned[i:i+8] for i in range(0, len(cleaned), 8)]
            result = []
            for char in chars:
                val = int(char, 2)
                if 32 <= val <= 126 or val == 10 or val == 13:  # 可打印字符
                    result.append(chr(val))
                else:
                    result.append('?')
            
            decoded = ''.join(result)
            readable_ratio = sum(c.isprintable() or c == '?' for c in decoded) / len(decoded)
            
            if 'flag' in decoded.lower():
                return 0.95
            
            confidence = 0.4 + readable_ratio * 0.4
            return min(confidence, 0.85)
        except:
            return 0
    
    def _detect_octal_confidence(self, text: str) -> float:
        octals = re.findall(r'[0-7]{2,3}', text)
        
        if len(octals) < 3:
            return 0
        
        try:
            result = []
            for octal in octals:
                val = int(octal, 8)
                if 32 <= val <= 126:
                    result.append(chr(val))
            
            decoded = ''.join(result)
            readable_ratio = sum(c.isprintable() for c in decoded) / max(len(decoded), 1)
            
            confidence = 0.3 + readable_ratio * 0.4
            return min(confidence, 0.8)
        except:
            return 0
    
    def _detect_decimal_ascii_confidence(self, text: str) -> float:
        decimals = re.findall(r'\d{1,3}', text)
        
        if len(decimals) < 5:
            return 0
        
        try:
            result = []
            for dec in decimals:
                val = int(dec)
                if 32 <= val <= 126:
                    result.append(chr(val))
            
            decoded = ''.join(result)
            readable_ratio = sum(c.isprintable() for c in decoded) / max(len(decoded), 1)
            
            confidence = 0.3 + readable_ratio * 0.4
            return min(confidence, 0.75)
        except:
            return 0
    
    def _detect_rot13_confidence(self, text: str) -> float:
        if not text or len(text) < 4:
            return 0
        
        # ROT13 后的文本应该是可读的英文字母
        alpha_count = sum(1 for c in text if c.isalpha())
        if alpha_count / len(text) < 0.5:
            return 0
        
        # 尝试 ROT13
        rotated = codecs.decode(text, 'rot_13')
        
        # 检查是否有改善
        original_printable = sum(1 for c in text if c.isalnum() or c.isspace())
        rotated_printable = sum(1 for c in rotated if c.isalnum() or c.isspace())
        
        if rotated_printable > original_printable * 0.9:
            return 0.6
        
        return 0
    
    def _detect_url_confidence(self, text: str) -> float:
        if '%' not in text:
            return 0
        
        # 检查 URL 编码模式
        url_pattern = r'%[0-9A-Fa-f]{2}'
        matches = re.findall(url_pattern, text)
        
        if len(matches) < 2:
            return 0
        
        try:
            decoded = urllib.parse.unquote(text)
            if decoded != text and decoded != text.replace('%', ''):
                return 0.7
        except:
            pass
        
        return 0
    
    def _detect_html_entities_confidence(self, text: str) -> float:
        if '&' not in text or ';' not in text:
            return 0
        
        # 匹配 HTML 实体
        entities = re.findall(r'&[a-zA-Z]+;|&#\d+;|&#x[0-9a-fA-F]+;', text)
        
        if len(entities) < 1:
            return 0
        
        try:
            decoded = html.unescape(text)
            if decoded != text:
                return 0.7
        except:
            pass
        
        return 0
    
    def _detect_unicode_escape_confidence(self, text: str) -> float:
        # 匹配 \uXXXX 格式
        pattern = r'\\u[0-9a-fA-F]{4}'
        matches = re.findall(pattern, text)
        
        if len(matches) < 1:
            return 0
        
        try:
            decoded = text.encode('utf-8').decode('unicode_escape')
            if decoded != text:
                return 0.8
        except:
            pass
        
        return 0
    
    def _detect_morse_confidence(self, text: str) -> float:
        # 检查是否包含有效的莫尔斯字符
        valid_morse = set('.-\\/ ')
        cleaned = text.strip().replace('   ', ' ')
        
        if not all(c in valid_morse or c.isalnum() or c == '/' for c in cleaned):
            return 0
        
        # 统计点和划
        dots_dashes = cleaned.replace(' ', '').replace('/', ' ')
        if len(dots_dashes) < 4:
            return 0
        
        dot_count = dots_dashes.count('.')
        dash_count = dots_dashes.count('-')
        
        if dot_count + dash_count < 4:
            return 0
        
        # 尝试解码
        decoded = MorseCode.decode(cleaned)
        if decoded and 'flag' in decoded.lower():
            return 0.95
        
        return 0.5 if decoded else 0


# ==================== 全局解码器实例 ====================

decoder = IntelligentDecoder()


def smart_decode(data: str, max_layers: int = 20) -> DecodeResult:
    """智能递归解码（主入口）"""
    return decoder.decode_recursive(data, max_layers)


def decode_once(data: str, encoding: str) -> Tuple[bool, str, Optional[str]]:
    """单层解码（主入口）"""
    return decoder.decode_single(data, encoding)


def custom_decode(data: str, order: List[str]) -> DecodeResult:
    """自定义顺序解码（主入口）"""
    return decoder.decode_custom_order(data, order)


def list_encodings() -> List[Dict[str, str]]:
    """列出所有支持的编码类型"""
    return [
        {"id": "base64", "name": "Base64", "description": "标准Base64编码"},
        {"id": "base32", "name": "Base32", "description": "标准Base32编码"},
        {"id": "base85", "name": "Base85", "description": "ASCII85编码"},
        {"id": "hex", "name": "Hex", "description": "十六进制编码"},
        {"id": "rot13", "name": "ROT13", "description": "凯撒13位偏移"},
        {"id": "url", "name": "URL编码", "description": "URL百分比编码"},
        {"id": "unicode_escape", "name": "Unicode转义", "description": "\\uXXXX格式"},
        {"id": "morse", "name": "莫尔斯电码", "description": "点划码"},
        {"id": "binary", "name": "二进制", "description": "8位二进制串"},
        {"id": "octal", "name": "八进制", "description": "八进制ASCII码"},
        {"id": "decimal_ascii", "name": "十进制ASCII", "description": "十进制数字串"},
        {"id": "html_entities", "name": "HTML实体", "description": "&amp;#编码;"},
        {"id": "ascii85", "name": "ASCII85", "description": "Adobe ASCII85"},
        {"id": "base64_url", "name": "Base64(URL)", "description": "URL-safe Base64"},
        {"id": "reverse", "name": "反转", "description": "字符串反转"},
    ]
