# -*- coding: utf-8 -*-
"""
CTF 隐写分析模块
支持: LSB隐写, EXIF分析, binwalk扫描, 010 Editor, steghide, zsteg, strings提取, 文件熵
"""

import binascii
import collections
import io
import math
import os
import re
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from skills.base import BaseSkill, SkillCommand, SkillInfo


def _check_tool(cmd: str) -> bool:
    result = subprocess.run(['which', cmd], capture_output=True, text=True)
    return result.returncode == 0


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counter = collections.Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counter.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return round(entropy, 6)


def _read_image_lsb(filepath: str) -> Optional[bytes]:
    try:
        from PIL import Image
    except ImportError:
        return None
    try:
        img = Image.open(filepath)
        if img.mode not in ('RGB', 'RGBA', 'L', 'P'):
            return None
        width, height = img.size
        bits = []
        for y in range(height):
            for x in range(width):
                pixel = img.getpixel((x, y))
                if isinstance(pixel, int):
                    bits.append(str(pixel & 1))
                else:
                    for i in range(min(3, len(pixel))):
                        bits.append(str(pixel[i] & 1))
        result = bytearray()
        for i in range(0, len(bits) - 7, 8):
            byte_bits = bits[i:i+8]
            byte_val = int(''.join(byte_bits), 2)
            if byte_val == 0:
                break
            result.append(byte_val)
        return bytes(result)
    except Exception:
        return None


def _extract_exif_raw(filepath: str) -> Dict[str, Any]:
    results = {}
    try:
        with open(filepath, 'rb') as f:
            data = f.read()
        # JPEG SOI: FF D8, EOI: FF D9
        if data[:2] != b'\xff\xd8':
            return {"error": "不是JPEG文件"}
        pos = 2
        while pos < len(data) - 4:
            if data[pos] != 0xFF:
                pos += 1
                continue
            marker = data[pos+1]
            if marker in (0xD8, 0xD9, 0x01, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8):
                pos += 2
                continue
            length = struct.unpack('>H', data[pos+2:pos+4])[0]
            if marker == 0xE1:
                # APP1 - EXIF
                exif_data = data[pos+4:pos+2+length]
                if exif_data[:4] == b'Exif':
                    results['has_exif'] = True
                    tiff_data = exif_data[4:]
                    results['raw_exif_length'] = len(tiff_data)
                    # 解析IFD
                    if len(tiff_data) >= 8:
                        byte_order = tiff_data[:2]
                        ifd_offset = struct.unpack(byte_order + 'I', tiff_data[4:8])[0]
                        results['byte_order'] = 'big' if byte_order == b'MM' else 'little'
                        results['ifd_offset'] = ifd_offset
                        results['exif_parsed'] = True
                        # 常见EXIF tag解析
                        common_tags = {
                            0x010F: 'Make', 0x0110: 'Model', 0x0112: 'Orientation',
                            0x011A: 'XResolution', 0x011B: 'YResolution',
                            0x0131: 'Software', 0x0132: 'DateTime',
                            0x8769: 'ExifIFD', 0x8825: 'GPS IFD',
                            0x9000: 'ExifVersion', 0x9003: 'DateTimeOriginal',
                            0x9004: 'DateTimeDigitized', 0x920A: 'FocalLength',
                            0xA001: 'ColorSpace', 0xA002: 'PixelXDimension',
                            0xA003: 'PixelYDimension',
                        }
                        results['common_tags'] = common_tags
                break
            pos += 2 + length
        if not results:
            results['has_exif'] = False
        return results
    except Exception as e:
        return {"error": str(e)}


# Flag 检测正则
FLAG_PATTERNS = [
    re.compile(r'flag\{[^}]+\}', re.IGNORECASE),
    re.compile(r'ctf\{[^}]+\}', re.IGNORECASE),
    re.compile(r'FLAG\{[^}]+\}'),
    re.compile(r'CTF\{[^}]+\}'),
    re.compile(r'hctf\{[^}]+\}', re.IGNORECASE),
    re.compile(r'sctf\{[^}]+\}', re.IGNORECASE),
    re.compile(r'actf\{[^}]+\}', re.IGNORECASE),
]

def _find_flags(text: str) -> List[str]:
    """在文本中搜索所有 flag 格式"""
    flags = []
    for pattern in FLAG_PATTERNS:
        matches = pattern.findall(text)
        flags.extend(matches)
    return list(set(flags))  # 去重


class SteganographyAnalyzer(BaseSkill):

    skill_info = SkillInfo(
        name="隐写分析",
        description="CTF隐写分析工具箱：LSB提取、EXIF分析、binwalk、010 Editor、steghide、zsteg、strings、文件熵",
        category="steganography",
        version="1.0.0",
        tags=[
            "lsb", "png", "jpg", "bmp", "wav", "binwalk", "exif",
            "010editor", "steghide", "zsteg", "stegsolve", "strings",
            "entropy", "steganography", "隐写"
        ],
        examples=[
            {"cmd": "lsb_extract", "input": "file.png", "desc": "从PNG提取LSB隐写数据"},
            {"cmd": "exif_analyze", "input": "photo.jpg", "desc": "分析图片EXIF信息"},
            {"cmd": "file_entropy", "input": "file.bin", "desc": "计算文件信息熵"},
        ]
    )

    commands = [
        SkillCommand(name="lsb_extract", description="从图片提取LSB隐写数据（纯Python，支持PNG/JPG/BMP）", command="lsb_extract",
                     args=[{"name": "filepath", "type": "string", "required": True, "description": "图片文件路径"}],
                     requires_input=True),
        SkillCommand(name="exif_analyze", description="分析图片EXIF信息", command="exif_analyze",
                     args=[{"name": "filepath", "type": "string", "required": True, "description": "图片文件路径"}],
                     requires_input=True),
        SkillCommand(name="binwalk_scan", description="用binwalk扫描文件嵌入内容", command="binwalk_scan",
                     args=[{"name": "filepath", "type": "string", "required": True, "description": "目标文件路径"}],
                     requires_input=True),
        SkillCommand(name="open_010editor", description="用010 Editor打开文件（macOS）", command="open_010editor",
                     args=[{"name": "filepath", "type": "string", "required": True, "description": "目标文件路径"}],
                     requires_input=True),
        SkillCommand(name="steghide_extract", description="用steghide提取隐写数据", command="steghide_extract",
                     args=[{"name": "filepath", "type": "string", "required": True, "description": "含隐写的文件路径"},
                           {"name": "passphrase", "type": "string", "required": False, "description": "密码（可选）"}],
                     requires_input=True),
        SkillCommand(name="zsteg_extract", description="用zsteg提取PNG隐写", command="zsteg_extract",
                     args=[{"name": "filepath", "type": "string", "required": True, "description": "PNG文件路径"}],
                     requires_input=True),
        SkillCommand(name="strings_extract", description="提取文件中的可打印字符串", command="strings_extract",
                     args=[{"name": "filepath", "type": "string", "required": True, "description": "目标文件路径"},
                           {"name": "min_length", "type": "int", "required": False, "description": "最小字符串长度（默认4）"}],
                     requires_input=True),
        SkillCommand(name="file_entropy", description="计算文件信息熵", command="file_entropy",
                     args=[{"name": "filepath", "type": "string", "required": True, "description": "目标文件路径"}],
                     requires_input=True),
    ]

    def __init__(self):
        self.has_pil = None
        self.binwalk_available = _check_tool('binwalk')
        self.steghide_available = _check_tool('steghide')
        self.zsteg_available = _check_tool('zsteg')
        self.exiftool_available = _check_tool('exiftool')
        self._010_available = os.path.exists('/Applications/010 Editor.app')

    def validate_input(self, command_name: str, **kwargs) -> Tuple[bool, Optional[str]]:
        if command_name in ('lsb_extract', 'exif_analyze', 'binwalk_scan', 'open_010editor',
                              'steghide_extract', 'zsteg_extract', 'strings_extract', 'file_entropy'):
            filepath = kwargs.get('filepath', '')
            if not filepath:
                return False, "filepath 参数不能为空"
            if not os.path.exists(filepath):
                return False, f"文件不存在: {filepath}"
        return True, None

    def execute(self, command_name: str, **kwargs) -> Dict[str, Any]:
        if command_name == 'lsb_extract':
            return self._lsb_extract(kwargs.get('filepath', ''))
        elif command_name == 'exif_analyze':
            return self._exif_analyze(kwargs.get('filepath', ''))
        elif command_name == 'binwalk_scan':
            return self._binwalk_scan(kwargs.get('filepath', ''))
        elif command_name == 'open_010editor':
            return self._open_010editor(kwargs.get('filepath', ''))
        elif command_name == 'steghide_extract':
            return self._steghide_extract(kwargs.get('filepath', ''), kwargs.get('passphrase', ''))
        elif command_name == 'zsteg_extract':
            return self._zsteg_extract(kwargs.get('filepath', ''))
        elif command_name == 'strings_extract':
            return self._strings_extract(kwargs.get('filepath', ''), kwargs.get('min_length', 4))
        elif command_name == 'file_entropy':
            return self._file_entropy(kwargs.get('filepath', ''))
        else:
            return {"error": f"未知命令: {command_name}"}

    def get_commands(self) -> List[SkillCommand]:
        return self.commands


    def _lsb_extract(self, filepath: str) -> Dict[str, Any]:
        # 检查 Pillow - 尝试多个路径
        if self.has_pil is None:
            try:
                from PIL import Image
                self.has_pil = True
            except ImportError:
                # 尝试项目虚拟环境
                venv_paths = [
                    '/Users/a1234/Applications/CTF-Solver/.venv/lib/python3.12/site-packages',
                ]
                for venv_path in venv_paths:
                    if venv_path not in sys.path:
                        sys.path.insert(0, venv_path)
                try:
                    from PIL import Image
                    self.has_pil = True
                except ImportError:
                    self.has_pil = False

        if not self.has_pil:
            return {
                "tool": "lsb_extract",
                "status": "error",
                "message": "需要安装 Pillow 库才能使用LSB提取",
                "install_hint": "cd /Users/a1234/Applications/CTF-Solver && uv pip install Pillow",
            }

        if not filepath or not os.path.exists(filepath):
            return {
                "tool": "lsb_extract",
                "status": "error",
                "message": f"文件不存在: {filepath}",
            }

        ext = os.path.splitext(filepath)[1].lower()
        if ext not in ('.png', '.jpg', '.jpeg', '.bmp', '.gif'):
            return {
                "tool": "lsb_extract",
                "status": "error",
                "message": f"暂不支持的文件格式: {ext}，推荐使用 PNG/BMP/JPG",
            }

        raw = _read_image_lsb(filepath)
        if raw is None:
            return {
                "tool": "lsb_extract",
                "status": "error",
                "message": "无法读取图片或提取LSB失败",
            }

        # 尝试解析为文本
        try:
            text = raw.decode('utf-8', errors='replace')
            printable = ''.join(c for c in text if c in __import__('string').printable)
            
            # 检测 flag
            flags = _find_flags(printable)
            
            if len(printable) > len(text) * 0.5:
                result = {
                    "tool": "lsb_extract",
                    "status": "success",
                    "filepath": filepath,
                    "data_type": "text",
                    "data": printable[:2000],  # 限制长度
                    "raw_bytes": raw.hex()[:200] + "..." if len(raw) > 100 else raw.hex(),
                }
                if flags:
                    result["flags"] = flags
                    result["flag_found"] = True
                return result
        except Exception:
            pass

        # 二进制数据也检测 flag
        try:
            text = raw.decode('latin-1', errors='replace')
            flags = _find_flags(text)
        except:
            flags = []

        result = {
            "tool": "lsb_extract",
            "status": "success",
            "filepath": filepath,
            "data_type": "binary",
            "data_length": len(raw),
            "hex_preview": raw[:64].hex(),
            "entropy": _entropy(raw),
        }
        if flags:
            result["flags"] = flags
            result["flag_found"] = True
        else:
            result["suggestion"] = "尝试 strings_extract 或 binwalk_scan 分析二进制数据"
        return result

    def _exif_analyze(self, filepath: str) -> Dict[str, Any]:
        if not filepath or not os.path.exists(filepath):
            return {
                "tool": "exif_analyze",
                "status": "error",
                "message": f"文件不存在: {filepath}",
            }
        
        ext = os.path.splitext(filepath)[1].lower()
        if ext not in ('.jpg', '.jpeg', '.png', '.tiff', '.tif'):
            return {
                "tool": "exif_analyze",
                "status": "error",
                "message": f"EXIF分析推荐JPEG/PNG/TIFF文件，当前: {ext}",
            }

        # 先尝试 exiftool
        if self.exiftool_available:
            try:
                result = subprocess.run(
                    ['exiftool', filepath],
                    capture_output=True, text=True, timeout=30
                )
                if result.returncode == 0:
                    # 检测 flag
                    flags = _find_flags(result.stdout)
                    res = {
                        "tool": "exif_analyze",
                        "source": "exiftool",
                        "status": "success",
                        "filepath": filepath,
                        "exif_data": result.stdout,
                    }
                    if flags:
                        res["flags"] = flags
                        res["flag_found"] = True
                    return res
            except Exception as e:
                pass

        # 纯Python解析
        raw_result = _extract_exif_raw(filepath)
        return {
            "tool": "exif_analyze",
            "source": "python_struct",
            "status": "success" if 'error' not in raw_result else 'error',
            "filepath": filepath,
            "details": raw_result,
            "suggestion": "安装 exiftool 可获得更详细的EXIF信息: brew install exiftool (macOS) / apt install exiftool (Linux)",
        }

    def _binwalk_scan(self, filepath: str) -> Dict[str, Any]:
        if not filepath or not os.path.exists(filepath):
            return {
                "tool": "binwalk_scan",
                "status": "error",
                "message": f"文件不存在: {filepath}",
            }

        # ===== 1. 文件头修复检测 =====
        header_fix = self._detect_header_fix(filepath)

        res = {
            "tool": "binwalk_scan",
            "filepath": filepath,
        }

        # ===== 2. binwalk 扫描 + 提取 =====
        if self.binwalk_available:
            try:
                # 先扫描
                scan = subprocess.run(
                    ['binwalk', filepath],
                    capture_output=True, text=True, timeout=60
                )
                scan_output = scan.stdout + scan.stderr
                res["scan_output"] = scan_output

                # 检测到嵌入文件则自动提取
                has_embedded = 'JPEG' in scan_output or 'PNG' in scan_output or 'GIF' in scan_output or \
                              'ZIP' in scan_output or 'PDF' in scan_output or 'RAR' in scan_output or \
                              'gzip' in scan_output or '7-zip' in scan_output or 'bzip2' in scan_output or \
                              'HTML' in scan_output or 'XML' in scan_output or 'POSIX tar' in scan_output

                extracted_flags = []
                extracted_dir = None

                if has_embedded:
                    # 自动提取嵌入文件到临时目录
                    import tempfile
                    extract_dir = tempfile.mkdtemp(prefix='binwalk_')
                    try:
                        ext = subprocess.run(
                            ['binwalk', '--extract', '--directory', extract_dir, filepath],
                            capture_output=True, text=True, timeout=120
                        )
                        res["extract_output"] = ext.stdout + ext.stderr
                        extracted_dir = extract_dir

                        # 搜索提取出的文件
                        for root, dirs, files in os.walk(extract_dir):
                            for f in files:
                                fpath = os.path.join(root, f)
                                try:
                                    with open(fpath, 'rb') as fh:
                                        content = fh.read()
                                    # 搜索flag
                                    text_content = content.decode('utf-8', errors='replace')
                                    flags = _find_flags(text_content)
                                    if flags:
                                        extracted_flags.extend(flags)
                                    # 检查提取文件是否也是损坏的
                                    sub_fix = self._detect_header_fix(fpath)
                                    if sub_fix.get('fixable'):
                                        extracted_flags.append(f"[修复提示] {fpath}: {sub_fix['description']}")
                                except:
                                    pass
                    except subprocess.TimeoutExpired:
                        res["extract_error"] = "提取超时"
                    except Exception as e:
                        res["extract_error"] = str(e)

                flags = _find_flags(scan_output)
                all_flags = list(set(flags + extracted_flags))

                res["status"] = "success"
                res["returncode"] = scan.returncode
                res["embedded_found"] = has_embedded
                if extracted_dir:
                    res["extracted_to"] = extracted_dir
                if all_flags:
                    res["flags"] = all_flags
                    res["flag_found"] = True

            except subprocess.TimeoutExpired:
                res["status"] = "error"
                res["message"] = "binwalk 执行超时"
            except Exception as e:
                res["status"] = "error"
                res["message"] = str(e)
        else:
            res["status"] = "unavailable"
            res["message"] = "binwalk 未安装"
            res["install_hint"] = {
                "macOS": "brew install binwalk",
                "Linux": "apt install binwalk  或  pip install binwalk",
            }

        # ===== 3. 加入文件头修复信息 =====
        if header_fix.get('fixable'):
            res["header_fix"] = header_fix
            # 修复后检查flag
            if header_fix.get('fixed_file'):
                try:
                    with open(header_fix['fixed_file'], 'rb') as fh:
                        fixed_content = fh.read()
                    text_content = fixed_content.decode('utf-8', errors='replace')
                    flags = _find_flags(text_content)
                    if flags:
                        res.setdefault("flags", []).extend(flags)
                        res["flag_found"] = True
                except:
                    pass

        return res

    def _detect_header_fix(self, filepath: str) -> Dict[str, Any]:
        """检测并修复损坏的文件头（CTF常见题型）"""
        SIGNATURES = {
            'png': (b'\x89PNG\r\n\x1a\n', b'\x89\x50\x4e\x47\x0d\x0a\x1a\x0a'),
            'jpg': (b'\xff\xd8\xff', b'\xff\xd8\xff\xe0'),
            'gif87': (b'GIF87a', b'\x47\x49\x46\x38\x37\x61'),
            'gif89': (b'GIF89a', b'\x47\x49\x46\x38\x39\x61'),
            'pdf': (b'%PDF', b'\x25\x50\x44\x46'),
            'zip': (b'PK\x03\x04', b'\x50\x4b\x03\x04'),
            'rar': (b'Rar!\x1a\x07', b'\x52\x61\x72\x21\x1a\x07'),
            'bmp': (b'BM', b'\x42\x4d'),
            '7z': (b'7z\xbc\xaf\x27\x1c', b'\x37\x7a\xbc\xaf\x27\x1c'),
        }

        result = {"fixable": False}
        try:
            with open(filepath, 'rb') as f:
                header = f.read(16)
            if len(header) < 4:
                return result

            # 检测文件扩展名/内容与头部的匹配
            lower_path = filepath.lower()

            # PNG: 头部应该有 89504e47，常见被改为 XXXX
            if header[4:8] == b'\r\n\x1a\n' or (b'IHDR' in open(filepath, 'rb').read(32)):
                if not header.startswith(b'\x89\x50\x4e\x47'):
                    import tempfile
                    fixed_path = tempfile.mktemp(suffix='.png', prefix='fixed_')
                    with open(filepath, 'rb') as f:
                        data = bytearray(f.read())
                    # 替换前8字节为正确的PNG签名
                    png_sig = b'\x89\x50\x4e\x47\x0d\x0a\x1a\x0a'
                    data[:8] = png_sig
                    with open(fixed_path, 'wb') as f:
                        f.write(data)
                    result = {
                        "fixable": True,
                        "type": "PNG",
                        "description": f"PNG文件头损坏: {header[:8].hex()} → 应为: 89504e470d0a1a0a",
                        "original_header": header[:8].hex(),
                        "correct_header": "89504e470d0a1a0a",
                        "fixed_file": fixed_path,
                        "auto_fixed": True,
                    }

            # JPG: 检查是否缺少 FF D8 FF
            elif lower_path.endswith(('.jpg', '.jpeg')) and not header.startswith(b'\xff\xd8\xff'):
                result = {
                    "fixable": True,
                    "type": "JPEG",
                    "description": f"JPEG文件头损坏: {header[:4].hex()} → 应为: ffd8ffe0/ffd8ffe1",
                    "original_header": header[:4].hex(),
                    "correct_header": "ffd8ffe0",
                }

            # GIF: 检查
            elif lower_path.endswith('.gif') and not (header.startswith(b'GIF87a') or header.startswith(b'GIF89a')):
                result = {
                    "fixable": True,
                    "type": "GIF",
                    "description": f"GIF文件头损坏: {header[:6].hex()}",
                    "original_header": header[:6].hex(),
                    "correct_header": "474946383961",
                }

        except Exception as e:
            result["error"] = str(e)

        return result

    def _open_010editor(self, filepath: str) -> Dict[str, Any]:
        app_path = '/Applications/010 Editor.app'
        if not os.path.exists(app_path):
            return {
                "tool": "open_010editor",
                "status": "unavailable",
                "message": "010 Editor 未安装在 /Applications/010 Editor.app",
                "suggestion": "请从 https://www.sweetscape.com/010editor/ 下载并安装",
            }

        try:
            subprocess.Popen(
                ['open', '-a', '010 Editor', filepath],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
            return {
                "tool": "open_010editor",
                "status": "success",
                "message": f"已在010 Editor中打开: {filepath}",
                "filepath": filepath,
            }
        except Exception as e:
            return {"tool": "open_010editor", "status": "error", "message": str(e)}

    def _steghide_extract(self, filepath: str, passphrase: str = '') -> Dict[str, Any]:
        if not self.steghide_available:
            return {
                "tool": "steghide_extract",
                "status": "unavailable",
                "message": "steghide 未安装",
                "install_hint": {
                    "macOS": "brew install steghide",
                    "Linux": "apt install steghide",
                    "Windows": "建议使用 WSL",
                },
                "suggestion": "隐写分析备选: binwalk_scan, lsb_extract",
            }

        import tempfile
        output_dir = tempfile.mkdtemp(prefix='ctf_steghide_')
        try:
            cmd = ['steghide', 'extract', '-sf', filepath, '-xf', os.path.join(output_dir, 'extracted.txt')]
            if passphrase:
                cmd.extend(['-p', passphrase])
            result = subprocess.run(
                cmd,
                capture_output=True, text=True, timeout=30,
                input='' if passphrase else None
            )
            output_file = os.path.join(output_dir, 'extracted.txt')
            extracted_data = None
            if os.path.exists(output_file):
                with open(output_file, 'rb') as f:
                    extracted_data = f.read()
                os.remove(output_file)
            os.rmdir(output_dir)

            return {
                "tool": "steghide_extract",
                "status": "success" if result.returncode == 0 else "failed",
                "filepath": filepath,
                "passphrase_used": bool(passphrase),
                "result": result.stdout or result.stderr or "提取完成（无输出）",
                "extracted_data": extracted_data.decode('utf-8', errors='replace') if extracted_data else None,
            }
        except Exception as e:
            return {"tool": "steghide_extract", "status": "error", "message": str(e)}

    def _zsteg_extract(self, filepath: str) -> Dict[str, Any]:
        if not filepath or not os.path.exists(filepath):
            return {
                "tool": "zsteg_extract",
                "status": "error",
                "message": f"文件不存在: {filepath}",
            }
        
        if not self.zsteg_available:
            return {
                "tool": "zsteg_extract",
                "status": "unavailable",
                "message": "zsteg 未安装（仅macOS/Linux，需要Ruby）",
                "install_hint": "gem install zsteg  或  brew install zsteg",
                "suggestion": "zsteg支持PNG/BMP的LSB/Stegsolve分析",
            }

        ext = os.path.splitext(filepath)[1].lower()
        if ext not in ('.png', '.bmp'):
            return {
                "tool": "zsteg_extract",
                "status": "error",
                "message": f"zsteg推荐PNG/BMP文件，当前: {ext}",
            }

        try:
            result = subprocess.run(
                ['zsteg', '-a', filepath],
                capture_output=True, text=True, timeout=60
            )
            output = result.stdout + result.stderr
            # 检测 flag
            flags = _find_flags(output)
            res = {
                "tool": "zsteg_extract",
                "status": "success",
                "filepath": filepath,
                "output": output,
                "returncode": result.returncode,
            }
            if flags:
                res["flags"] = flags
                res["flag_found"] = True
            return res
        except subprocess.TimeoutExpired:
            return {"tool": "zsteg_extract", "status": "error", "message": "zsteg 执行超时"}
        except Exception as e:
            return {"tool": "zsteg_extract", "status": "error", "message": str(e)}

    def _strings_extract(self, filepath: str, min_length: int = 4) -> Dict[str, Any]:
        if not filepath or not os.path.exists(filepath):
            return {
                "tool": "strings_extract",
                "status": "error",
                "message": f"文件不存在: {filepath}",
            }
        
        strings_list = []
        
        if _check_tool('strings'):
            try:
                result = subprocess.run(
                    ['strings', '-n', str(min_length), filepath],
                    capture_output=True, text=True, timeout=30
                )
                strings_list = [s for s in result.stdout.split('\n') if s]
            except Exception as e:
                pass

        if not strings_list:
            # 纯Python fallback
            try:
                with open(filepath, 'rb') as f:
                    data = f.read(1024 * 1024)  # 最多读取1MB
                printable = __import__('string').printable.encode()
                current = bytearray()
                for byte in data:
                    if byte in printable:
                        current.append(byte)
                    else:
                        if len(current) >= min_length:
                            strings_list.append(current.decode('utf-8', errors='replace'))
                        current = bytearray()
                if len(current) >= min_length:
                    strings_list.append(current.decode('utf-8', errors='replace'))
            except Exception as e:
                return {"tool": "strings_extract", "status": "error", "message": str(e)}

        # 检测 flag
        all_text = '\n'.join(strings_list)
        flags = _find_flags(all_text)
        
        res = {
            "tool": "strings_extract",
            "source": "system_strings" if _check_tool('strings') else "python_fallback",
            "status": "success",
            "filepath": filepath,
            "count": len(strings_list),
            "strings": strings_list[:200],
            "truncated": len(strings_list) > 200,
        }
        if flags:
            res["flags"] = flags
            res["flag_found"] = True
        return res

    def _file_entropy(self, filepath: str) -> Dict[str, Any]:
        if not filepath or not os.path.exists(filepath):
            return {
                "tool": "file_entropy",
                "status": "error",
                "message": f"文件不存在: {filepath}",
            }
        
        try:
            file_size = os.path.getsize(filepath)
            with open(filepath, 'rb') as f:
                data = f.read(min(file_size, 10 * 1024 * 1024))  # 最多10MB
            entropy = _entropy(data)
            # 熵分析
            if entropy < 3:
                interpretation = "低熵：文件可能是文本或简单编码（如ASCII）"
            elif entropy < 6:
                interpretation = "中低熵：可能是简单压缩或结构化数据"
            elif entropy < 7:
                interpretation = "中等熵：可能是标准压缩或加密数据"
            elif entropy < 8:
                interpretation = "高熵：强烈暗示加密或强压缩"
            else:
                interpretation = "极高熵：高度随机的数据，可能为强加密或随机数"
            return {
                "tool": "file_entropy",
                "status": "success",
                "filepath": filepath,
                "file_size": file_size,
                "entropy": entropy,
                "interpretation": interpretation,
                "bytes_analyzed": len(data),
            }
        except Exception as e:
            return {"tool": "file_entropy", "status": "error", "message": str(e)}
