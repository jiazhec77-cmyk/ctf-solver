#!/usr/bin/env python3
"""
CTF-Solver 隐写分析模块
====================
支持图片、音频、文件隐写检测和提取
"""

import base64
import io
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple


# 尝试导入 PIL
try:
    from PIL import Image
    import numpy as np
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False
    np = None


# ==================== 工具路径 ====================

TOOL_PATHS = {
    "010_editor": "/Applications/010 Editor.app/Contents/MacOS/010 Editor",
    "zsteg": shutil.which("zsteg"),
    "steghide": shutil.which("steghide"),
    "binwalk": shutil.which("binwalk"),
    "exiftool": shutil.which("exiftool"),
    "foremost": shutil.which("foremost"),
    "pngcheck": shutil.which("pngcheck"),
    "jpegtran": shutil.which("jpegtran"),
}


# ==================== 数据结构 ====================

@dataclass
class StegoResult:
    """隐写分析结果"""
    file_path: str
    file_type: str
    detected_methods: List[str] = field(default_factory=list)
    extracted_data: Dict[str, Any] = field(default_factory=dict)
    tool_outputs: Dict[str, str] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)
    lsb_planes: List[str] = field(default_factory=list)
    binary_signature: Optional[str] = None
    success: bool = False
    error: Optional[str] = None


@dataclass
class ExtractedFile:
    """提取的文件"""
    name: str
    path: str
    size: int
    file_type: str


# ==================== 文件签名分析 ====================

FILE_SIGNATURES = {
    "png": [
        (b"\x89PNG\r\n\x1a\n", "PNG 签名"),
    ],
    "jpg": [
        (b"\xff\xd8\xff", "JPEG 签名"),
        (b"\xff\xd8\xff\xe0", "JPEG APP0"),
        (b"\xff\xd8\xff\xe1", "JPEG APP1 (EXIF)"),
        (b"\xff\xd8\xff\xe2", "JPEG APP2"),
        (b"\xff\xd8\xff\xdb", "JPEG DQT"),
        (b"\xff\xd8\xff\xc0", "JPEG SOF0"),
        (b"\xff\xd8\xff\xc4", "JPEG DHT"),
        (b"\xff\xd8\xff\xdd", "JPEG DRI"),
    ],
    "gif": [
        (b"GIF87a", "GIF87a"),
        (b"GIF89a", "GIF89a"),
    ],
    "bmp": [
        (b"BM", "BMP 签名"),
        (b"BA", "BMP Bitmap Array"),
        (b"CI", "BMP Color Icon"),
        (b"CP", "BMP Color Pointer"),
        (b"IC", "BMP Icon"),
        (b"PT", "BMP Pointer"),
    ],
    "pdf": [
        (b"%PDF-", "PDF 签名"),
    ],
    "zip": [
        (b"PK\x03\x04", "ZIP 签名"),
        (b"PK\x05\x06", "ZIP 空档案"),
        (b"PK\x07\x08", "ZIP spanned"),
    ],
    "wav": [
        (b"RIFF", "RIFF 容器"),
        (b"WAVE", "WAVE 音频"),
    ],
    "mp3": [
        (b"ID3", "MP3 ID3标签"),
        (b"\xff\xfb", "MP3 帧"),
        (b"\xff\xfa", "MP3 帧"),
    ],
    "rar": [
        (b"Rar!\x1a\x07", "RAR 签名"),
    ],
    "tar": [
        (b"ustar", "TAR 签名"),
    ],
    "elf": [
        (b"\x7fELF", "ELF 可执行文件"),
    ],
    "exe": [
        (b"MZ", "DOS/Windows EXE"),
    ],
}


# ==================== 隐写分析器类 ====================

class StegoAnalyzer:
    """隐写分析器"""
    
    def __init__(self):
        self.temp_dir = tempfile.mkdtemp(prefix="ctf_stego_")
        self.results: List[StegoResult] = []
    
    def __del__(self):
        """清理临时目录"""
        try:
            shutil.rmtree(self.temp_dir, ignore_errors=True)
        except:
            pass
    
    def analyze_file(self, file_path: str) -> StegoResult:
        """分析文件是否存在隐写"""
        result = StegoResult(
            file_path=file_path,
            file_type=self._detect_file_type(file_path)
        )
        
        try:
            # 1. 文件签名分析
            result.binary_signature = self._analyze_file_signature(file_path)
            
            # 2. 根据文件类型调用特定分析
            ext = Path(file_path).suffix.lower()
            
            if ext in ['.png', '.jpg', '.jpeg', '.gif', '.bmp']:
                self._analyze_image(file_path, result)
            elif ext in ['.wav', '.mp3', '.aac']:
                self._analyze_audio(file_path, result)
            else:
                self._analyze_generic(file_path, result)
            
            result.success = True
            
        except Exception as e:
            result.error = str(e)
        
        self.results.append(result)
        return result
    
    def _detect_file_type(self, file_path: str) -> str:
        """检测文件类型"""
        try:
            result = subprocess.run(
                ["file", "-b", file_path],
                capture_output=True, text=True, timeout=5
            )
            return result.stdout.strip()
        except:
            return Path(file_path).suffix.lower()
    
    def _analyze_file_signature(self, file_path: str) -> str:
        """分析文件签名"""
        signatures_found = []
        
        try:
            with open(file_path, 'rb') as f:
                header = f.read(1024)
            
            for file_type, sigs in FILE_SIGNATURES.items():
                for sig, name in sigs:
                    if header.startswith(sig):
                        signatures_found.append(f"{name} ({file_type})")
            
            return ", ".join(signatures_found) if signatures_found else "Unknown"
        except:
            return "Error reading file"
    
    def _analyze_image(self, file_path: str, result: StegoResult):
        """分析图片隐写"""
        result.detected_methods.append("file_signature")
        
        # LSB 分析
        if PIL_AVAILABLE:
            lsb_result = self._analyze_lsb(file_path)
            if lsb_result:
                result.lsb_planes = lsb_result
                result.detected_methods.append("lsb")
        
        # 工具分析
        if TOOL_PATHS["zsteg"]:
            output = self._run_tool("zsteg", ["-a", file_path])
            if output and "extracted" in output.lower():
                result.tool_outputs["zsteg"] = output
                result.detected_methods.append("zsteg")
        
        if TOOL_PATHS["exiftool"]:
            output = self._run_tool("exiftool", [file_path])
            result.tool_outputs["exiftool"] = output
            if "Comment" in output or "Description" in output:
                result.detected_methods.append("metadata")
        
        # binwalk 分析
        if TOOL_PATHS["binwalk"]:
            output = self._run_tool("binwalk", [file_path])
            result.tool_outputs["binwalk"] = output
            if "PNG" in output or "JPEG" in output or "ZIP" in output:
                result.detected_methods.append("embedded_file")
        
        # 检查 PNG IDAT 块
        if result.file_type.lower().startswith("png"):
            result.warnings.extend(self._check_png_chunks(file_path))
    
    def _analyze_audio(self, file_path: str, result: StegoResult):
        """分析音频隐写"""
        result.detected_methods.append("file_signature")
        
        # 工具分析
        if TOOL_PATHS["exiftool"]:
            output = self._run_tool("exiftool", [file_path])
            result.tool_outputs["exiftool"] = output
        
        # binwalk 分析
        if TOOL_PATHS["binwalk"]:
            output = self._run_tool("binwalk", [file_path])
            result.tool_outputs["binwalk"] = output
            if "ZIP" in output or "PNG" in output:
                result.detected_methods.append("embedded_file")
    
    def _analyze_generic(self, file_path: str, result: StegoResult):
        """通用文件分析"""
        # strings 分析
        try:
            result_subprocess = subprocess.run(
                ["strings", "-n", "4", file_path],
                capture_output=True, text=True, timeout=10
            )
            strings_output = result_subprocess.stdout
            
            # 查找 flag
            flag_matches = re.findall(r'flag\{[^}]+\}', strings_output, re.IGNORECASE)
            if flag_matches:
                result.extracted_data["flags_from_strings"] = flag_matches
                result.detected_methods.append("strings_flag")
            
            # 查找可能的隐藏数据
            hidden_patterns = [
                r'[A-Za-z0-9+/]{20,}={0,2}',  # Base64
                r'[0-9a-fA-F]{32,}',  # Hex
            ]
            
            for pattern in hidden_patterns:
                matches = re.findall(pattern, strings_output)
                if len(matches) > 5:
                    result.extracted_data["hidden_strings"] = matches[:20]
                    result.detected_methods.append("strings_patterns")
                    break
                
        except Exception as e:
            result.warnings.append(f"strings analysis failed: {e}")
        
        # binwalk 分析
        if TOOL_PATHS["binwalk"]:
            output = self._run_tool("binwalk", [file_path])
            result.tool_outputs["binwalk"] = output
    
    def _analyze_lsb(self, image_path: str) -> Optional[List[str]]:
        """LSB 隐写分析"""
        if not PIL_AVAILABLE:
            return None
        
        try:
            img = Image.open(image_path)
            
            if img.mode not in ['RGB', 'RGBA', 'L']:
                return None
            
            # 转换为 numpy 数组
            pixels = np.array(img)
            
            results = []
            
            # Red plane LSB
            if len(pixels.shape) >= 3:
                red_lsb = pixels[:, :, 0] & 1
                decoded = self._lsb_to_text(red_lsb)
                if decoded:
                    results.append(f"Red LSB: {decoded[:200]}")
                
                # Green plane LSB
                green_lsb = pixels[:, :, 1] & 1
                decoded = self._lsb_to_text(green_lsb)
                if decoded:
                    results.append(f"Green LSB: {decoded[:200]}")
                
                # Blue plane LSB
                blue_lsb = pixels[:, :, 2] & 1
                decoded = self._lsb_to_text(blue_lsb)
                if decoded:
                    results.append(f"Blue LSB: {decoded[:200]}")
                
                # Combined LSB
                if img.mode == 'RGB':
                    combined_lsb = (pixels[:, :, 0] & 1) << 2 | (pixels[:, :, 1] & 1) << 1 | (pixels[:, :, 2] & 1)
                    decoded = self._lsb_to_text(combined_lsb)
                    if decoded:
                        results.append(f"Combined RGB LSB: {decoded[:200]}")
            
            return results if results else None
            
        except Exception as e:
            return None
    
    def _lsb_to_text(self, plane: np.ndarray) -> Optional[str]:
        """从 LSB 平面提取文本"""
        try:
            # 展平并获取每字节
            flat = plane.flatten()
            
            # 每 8 位组成一个字节
            bytes_data = []
            for i in range(0, len(flat) - 7, 8):
                byte = 0
                for j in range(8):
                    byte = (byte << 1) | flat[i + j]
                bytes_data.append(byte)
            
            # 转换为字符串
            result = bytes(bytes_data).decode('utf-8', errors='ignore')
            
            # 检查是否包含可读文本
            if len(result) > 4:
                # 检查是否包含 flag 或其他有意义的内容
                if any(keyword in result.lower() for keyword in ['flag', 'ctf', 'secret', 'hidden', 'password']):
                    return result.strip('\x00')
                
                # 检查可打印字符比例
                printable = sum(1 for c in result if c.isprintable() or c.isspace())
                if printable / len(result) > 0.8:
                    return result.strip('\x00')
            
            return None
            
        except:
            return None
    
    def _check_png_chunks(self, file_path: str) -> List[str]:
        """检查 PNG 块"""
        warnings = []
        
        try:
            if TOOL_PATHS["pngcheck"]:
                output = self._run_tool("pngcheck", ["-v", file_path])
                if "ERROR" in output or "WARNING" in output:
                    warnings.append("PNG 结构异常")
        except:
            pass
        
        # 手动检查可疑块
        try:
            with open(file_path, 'rb') as f:
                f.read(8)  # PNG signature
                
                while True:
                    length_data = f.read(4)
                    if len(length_data) < 4:
                        break
                    
                    length = int.from_bytes(length_data, 'big')
                    chunk_type = f.read(4).decode('ascii', errors='ignore')
                    
                    # 检查非标准块
                    standard_chunks = {'IHDR', 'PLTE', 'IDAT', 'IEND', 'tEXt', 'zTXt', 
                                      'iTXt', 'bKGD', 'pHYs', 'tIME', 'gAMA', 'cHRM'}
                    
                    if chunk_type not in standard_chunks and chunk_type:
                        warnings.append(f"非标准 PNG 块: {chunk_type} (长度: {length})")
                    
                    f.seek(length + 4, 1)  # Skip chunk data and CRC
                    
                    if chunk_type == 'IEND':
                        break
                        
        except Exception as e:
            warnings.append(f"Png 块分析失败: {e}")
        
        return warnings
    
    def _run_tool(self, tool_name: str, args: List[str]) -> str:
        """运行外部工具"""
        tool = TOOL_PATHS.get(tool_name)
        if not tool:
            return f"{tool_name} not found"
        
        try:
            result = subprocess.run(
                [tool] + args,
                capture_output=True,
                text=True,
                timeout=60
            )
            return result.stdout + result.stderr
        except subprocess.TimeoutExpired:
            return f"{tool_name} timeout"
        except Exception as e:
            return f"{tool_name} error: {e}"
    
    def extract_stego_data(self, file_path: str, method: str = "all") -> Dict[str, Any]:
        """提取隐写数据"""
        results = {}
        
        if method in ["all", "lsb"] and PIL_AVAILABLE:
            if Path(file_path).suffix.lower() in ['.png', '.jpg', '.jpeg', '.gif', '.bmp']:
                results["lsb"] = self._extract_lsb_data(file_path)
        
        if method in ["all", "steghide"]:
            if TOOL_PATHS["steghide"]:
                results["steghide"] = self._extract_steghide(file_path)
        
        if method in ["all", "binwalk"]:
            if TOOL_PATHS["binwalk"]:
                results["binwalk"] = self._extract_embedded(file_path)
        
        return results
    
    def _extract_lsb_data(self, file_path: str) -> Dict[str, Any]:
        """提取 LSB 数据"""
        try:
            img = Image.open(file_path)
            pixels = np.array(img)
            
            extracted = {}
            
            if len(pixels.shape) >= 3:
                for i, channel in enumerate(['Red', 'Green', 'Blue']):
                    if i < pixels.shape[2]:
                        lsb = pixels[:, :, i] & 1
                        text = self._lsb_to_text(lsb)
                        if text:
                            extracted[channel] = text
            
            return extracted
        except Exception as e:
            return {"error": str(e)}
    
    def _extract_steghide(self, file_path: str) -> Dict[str, Any]:
        """提取 steghide 数据"""
        output_file = os.path.join(self.temp_dir, "steghide_extract.txt")
        
        try:
            # 尝试无密码提取
            result = subprocess.run(
                ["steghide", "extract", "-sf", file_path, "-xf", output_file, "-p", ""],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if result.returncode == 0 and os.path.exists(output_file):
                with open(output_file, 'rb') as f:
                    content = f.read()
                
                # 尝试多种解码
                try:
                    return {"text": content.decode('utf-8')}
                except:
                    return {"binary": base64.b64encode(content).decode()}
            
            return {"status": "no_data_found" if "no" in result.stderr.lower() else result.stderr}
            
        except Exception as e:
            return {"error": str(e)}
    
    def _extract_embedded(self, file_path: str) -> Dict[str, Any]:
        """使用 binwalk 提取嵌入文件"""
        extract_dir = os.path.join(self.temp_dir, "binwalk_extract")
        os.makedirs(extract_dir, exist_ok=True)
        
        try:
            result = subprocess.run(
                ["binwalk", "-e", "-M", "-r", "-y", "all", "-o", "0", file_path],
                capture_output=True,
                text=True,
                timeout=60,
                cwd=extract_dir
            )
            
            # 查找提取的文件
            extracted_files = []
            for root, dirs, files in os.walk(extract_dir):
                for f in files:
                    if not f.startswith('_'):
                        fpath = os.path.join(root, f)
                        extracted_files.append({
                            "name": f,
                            "path": fpath,
                            "size": os.path.getsize(fpath)
                        })
            
            return {
                "files": extracted_files,
                "binwalk_output": result.stdout
            }
            
        except Exception as e:
            return {"error": str(e)}
    
    def open_in_010_editor(self, file_path: str) -> bool:
        """在 010 Editor 中打开文件"""
        editor = TOOL_PATHS.get("010_editor")
        if not editor or not os.path.exists(editor):
            editor = TOOL_PATHS.get("010_editor", "/Applications/010 Editor.app/Contents/MacOS/010 Editor")
        
        if os.path.exists(editor):
            try:
                subprocess.Popen([editor, file_path])
                return True
            except:
                pass
        
        return False


# ==================== 工具函数 ====================

def analyze_image_steganography(image_path: str) -> StegoResult:
    """分析图片隐写（便捷函数）"""
    analyzer = StegoAnalyzer()
    return analyzer.analyze_file(image_path)


def extract_stego_data(file_path: str, method: str = "all") -> Dict[str, Any]:
    """提取隐写数据（便捷函数）"""
    analyzer = StegoAnalyzer()
    return analyzer.extract_stego_data(file_path, method)


def get_tool_status() -> Dict[str, bool]:
    """获取隐写工具状态"""
    return {
        name: bool(path and os.path.exists(path))
        for name, path in TOOL_PATHS.items()
    }


def open_file_in_editor(file_path: str, editor: str = "010") -> bool:
    """在指定编辑器中打开文件"""
    if editor == "010":
        analyzer = StegoAnalyzer()
        return analyzer.open_in_010_editor(file_path)
    return False
