#!/usr/bin/env python3
"""
CTF-Solver 工具集成模块
====================
统一的工具 API，支持从外部工具模块加载和内置 fallback 实现
"""

import base64
import binascii
import codecs
import hashlib
import json
import math
import re
import subprocess
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Type

# ==================== 尝试导入外部工具 ====================
_external_tools_available = False
_EXTERNAL_TOOLS = {
    "PwnTools": None,
    "CryptoTools": None,
    "WebTools": None,
    "ReverseTools": None,
    "MiscTools": None,
}

try:
    import sys
    external_path = Path("/Users/a1234/ctf-ai-agent/ctf_agent/tools/tools.py")
    if external_path.exists():
        sys.path.insert(0, str(external_path.parent.parent.parent))
        from ctf_agent.tools.tools import PwnTools, CryptoTools, WebTools, ReverseTools, MiscTools, TOOLS_MAP as _EXTERNAL_TOOLS_MAP
        
        _EXTERNAL_TOOLS["PwnTools"] = PwnTools
        _EXTERNAL_TOOLS["CryptoTools"] = CryptoTools
        _EXTERNAL_TOOLS["WebTools"] = WebTools
        _EXTERNAL_TOOLS["ReverseTools"] = ReverseTools
        _EXTERNAL_TOOLS["MiscTools"] = MiscTools
        _external_tools_available = True
except ImportError:
    _external_tools_available = False


# ==================== 内置工具 Stub 实现 ====================

class BuiltinPwnTools:
    """内置 Pwn 工具 (fallback)"""
    
    @staticmethod
    def checksec(binary_path: str) -> Dict[str, Any]:
        try:
            result = subprocess.run(
                ["checksec", "--file=" + binary_path, "--output=json"],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode == 0:
                return json.loads(result.stdout)
        except:
            pass
        
        try:
            result = subprocess.run(
                ["readelf", "-l", binary_path],
                capture_output=True, text=True, timeout=5
            )
            output = result.stdout
            
            protections = {
                "nx": "GNU_STACK" in output and "RWE" not in output,
                "pie": False,
                "relro": "BIND_NOW" in output,
                "canary": False,
                "stripped": False
            }
            
            result2 = subprocess.run(
                ["file", binary_path],
                capture_output=True, text=True, timeout=5
            )
            file_output = result2.stdout
            protections["pie"] = "PIE executable" in file_output
            protections["stripped"] = "stripped" in file_output
            
            return protections
        except Exception as e:
            return {"error": str(e), "note": "请安装checksec或binutils"}
    
    @staticmethod
    def file_info(path: str) -> Dict[str, Any]:
        try:
            result = subprocess.run(
                ["file", path],
                capture_output=True, text=True, timeout=5
            )
            output = result.stdout.strip()
            
            info = {"raw_output": output, "path": path}
            
            if "ELF" in output:
                info["type"] = "ELF"
                info["arch"] = "x86-64" if "x86-64" in output else "i386" if "80386" in output else "unknown"
                info["bits"] = 64 if "x86-64" in output else 32 if "80386" in output else "unknown"
                info["linking"] = "dynamically linked" if "dynamically linked" in output else "statically linked"
                info["stripped"] = "stripped" in output
            
            return info
        except Exception as e:
            return {"error": str(e)}
    
    @staticmethod
    def strings(path: str, grep: Optional[str] = None, min_length: int = 4) -> List[str]:
        try:
            cmd = ["strings", "-n", str(min_length), path]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            lines = result.stdout.strip().split("\n")
            
            if grep:
                pattern = re.compile(grep, re.IGNORECASE)
                lines = [l for l in lines if pattern.search(l)]
            
            return lines[:100]
        except Exception as e:
            return [f"Error: {e}"]
    
    @staticmethod
    def disassemble(binary_path: str, function: str = "main", depth: int = 50) -> str:
        try:
            cmd = ["objdump", "-d", "-M", "intel", binary_path]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            output = result.stdout
            
            pattern = rf"<{function}>:.*?\n(?:\s+[0-9a-f]+:.*?\n)+"
            match = re.search(pattern, output, re.DOTALL)
            
            if match:
                func_asm = match.group(0)
                lines = func_asm.strip().split("\n")[:depth]
                return "\n".join(lines)
            else:
                return f"Function '{function}' not found.\nFirst 100 lines:\n" + "\n".join(output.split("\n")[:100])
        except Exception as e:
            return f"Error: {e}"
    
    @staticmethod
    def check_dangerous_functions(binary_path: str) -> Dict[str, Any]:
        dangerous = [
            "gets", "strcpy", "sprintf", "scanf", "memcpy", "strcat",
            "printf", "system", "exec", "popen", "malloc", "free"
        ]
        
        try:
            result = subprocess.run(
                ["nm", "-D", binary_path],
                capture_output=True, text=True, timeout=5
            )
            output = result.stdout
            
            found = {}
            for func in dangerous:
                if func in output:
                    found[func] = output.count(func)
            
            return {
                "dangerous_functions": found,
                "risk_level": "HIGH" if len(found) > 5 else "MEDIUM" if len(found) > 2 else "LOW"
            }
        except:
            return {"error": "nm command failed"}
    
    @staticmethod
    def find_gadgets(binary_path: str, keyword: Optional[str] = None, depth: int = 10) -> List[str]:
        try:
            cmd = ["ROPgadget", "--binary", binary_path, "--only", "pop|ret|syscall|int"]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            
            lines = result.stdout.strip().split("\n")
            gadgets = []
            
            for line in lines:
                if ":" in line:
                    addr, gadget = line.split(":", 1)
                    gadget = gadget.strip()
                    if keyword and keyword in gadget:
                        gadgets.append(gadget)
                    elif not keyword:
                        gadgets.append(gadget)
            
            return gadgets[:depth]
        except:
            return ["ROPgadget not found. Install: pip install ropgadget"]
    
    @staticmethod
    def pattern_create_offset(length: int = 200, crash_value: Optional[str] = None) -> Dict[str, Any]:
        try:
            from pwn import cyclic, cyclic_find
            pattern = cyclic(length).decode()
            
            if crash_value:
                offset = cyclic_find(crash_value.encode())
                return {"pattern": pattern, "offset": offset, "length": length}
            
            return {"pattern": pattern, "length": length}
        except:
            charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
            pattern = ""
            for i in range(length):
                pattern += charset[i % 26] + charset[(i // 26) % 26] + str(i % 10)
            return {"pattern": pattern[:length], "length": length}
    
    @staticmethod
    def libc_version(binary_path: str) -> Dict[str, Any]:
        try:
            result = subprocess.run(
                ["ldd", binary_path],
                capture_output=True, text=True, timeout=5
            )
            output = result.stdout
            
            libc_info = {"linked_libraries": []}
            
            for line in output.split("\n"):
                if "libc" in line.lower():
                    libc_info["libc"] = line.strip()
                if "=>" in line:
                    lib = line.split("=>")[0].strip()
                    libc_info["linked_libraries"].append(lib)
            
            return libc_info
        except Exception as e:
            return {"error": str(e)}
    
    @staticmethod
    def analyze_libc(libc_path: str, extract_symbols: bool = True) -> Dict[str, Any]:
        result = {
            "path": libc_path,
            "one_gadgets": [],
            "symbols": {},
            "version": "unknown"
        }
        
        try:
            og_result = subprocess.run(
                ["one_gadget", libc_path],
                capture_output=True, text=True, timeout=10
            )
            if og_result.returncode == 0:
                result["one_gadgets"] = og_result.stdout.strip().split("\n")
        except:
            result["one_gadgets"] = ["one_gadget not installed"]
        
        if extract_symbols:
            try:
                nm_result = subprocess.run(
                    ["nm", "-D", libc_path],
                    capture_output=True, text=True, timeout=10
                )
                symbols = {}
                for line in nm_result.stdout.split("\n"):
                    if "system" in line or "binsh" in line or "execve" in line:
                        parts = line.split()
                        if len(parts) >= 3:
                            symbols[parts[2]] = parts[0]
                result["symbols"] = symbols
            except:
                pass
        
        return result
    
    @staticmethod
    def vmmap_analysis(binary_path: str) -> Dict[str, Any]:
        return {"note": "Memory map analysis requires running process with /proc/PID/maps"}
    
    @staticmethod
    def heap_analysis(binary_path: str, chunk_addr: Optional[str] = None) -> Dict[str, Any]:
        return {"note": "Heap analysis requires debugging with gdb/pwndbg"}


class BuiltinCryptoTools:
    """内置 Crypto 工具 (fallback)"""
    
    @staticmethod
    def analyze_cipher(ciphertext: str, hint: Optional[str] = None) -> Dict[str, Any]:
        ct_clean = ciphertext.replace(" ", "").replace("\n", "")
        
        analysis = {
            "length": len(ct_clean),
            "is_hex": all(c in "0123456789abcdefABCDEF" for c in ct_clean),
            "is_base64": all(c in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=" for c in ct_clean),
            "possible_types": []
        }
        
        length = len(ct_clean)
        if analysis["is_hex"]:
            length //= 2
        
        if length in [16, 24, 32]:
            analysis["possible_types"].append("AES key")
        if length % 16 == 0:
            analysis["possible_types"].append("AES encrypted")
        if length == 256 or length == 512:
            analysis["possible_types"].append("RSA key component")
        
        if analysis["is_base64"]:
            try:
                decoded = base64.b64decode(ct_clean)
                analysis["decoded_length"] = len(decoded)
                analysis["decoded_preview"] = decoded[:50].hex()
            except:
                pass
        
        if analysis["is_hex"] and len(ct_clean) % 2 == 0:
            try:
                data = bytes.fromhex(ct_clean)
                entropy = -sum((data.count(b) / len(data)) * math.log2(data.count(b) / len(data)) 
                              for b in set(data) if data.count(b) > 0)
                analysis["entropy"] = round(entropy, 4)
                if entropy > 7.5:
                    analysis["possible_types"].append("High entropy - likely encrypted")
            except:
                pass
        
        return analysis
    
    @staticmethod
    def frequency_analysis(text: str, alphabet: str = "abcdefghijklmnopqrstuvwxyz") -> Dict[str, Any]:
        text_lower = text.lower()
        total = sum(1 for c in text_lower if c in alphabet)
        
        freq = {c: text_lower.count(c) / total * 100 if total > 0 else 0 
                for c in alphabet}
        
        sorted_freq = sorted(freq.items(), key=lambda x: x[1], reverse=True)
        english_freq = "etaoinshrdlcumwfgypbvkjxqz"
        
        return {
            "frequencies": dict(sorted_freq),
            "most_common": [c for c, _ in sorted_freq[:6]],
            "suggested_shift": (ord(sorted_freq[0][0]) - ord('e')) % 26 if sorted_freq else 0,
            "is_english_like": all(c in english_freq[:6] for c, _ in sorted_freq[:3])
        }
    
    @staticmethod
    def rsa_analysis(n: str, e: str = "65537", c: Optional[str] = None,
                     p: Optional[str] = None, q: Optional[str] = None) -> Dict[str, Any]:
        from math import gcd
        
        result = {"vulnerable": False, "attacks": []}
        
        try:
            n_int = int(n, 0) if isinstance(n, str) else int(n)
            e_int = int(e, 0) if isinstance(e, str) else int(e)
            
            result["n_bits"] = n_int.bit_length()
            
            if e_int < 3:
                result["vulnerable"] = True
                result["attacks"].append("Small public exponent (e < 3)")
            
            small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47]
            for prime in small_primes:
                if n_int % prime == 0:
                    result["vulnerable"] = True
                    result["attacks"].append(f"Small factor found: {prime}")
                    result["p"] = prime
                    result["q"] = n_int // prime
                    break
            
            if p and q:
                p_int = int(p, 0)
                q_int = int(q, 0)
                phi = (p_int - 1) * (q_int - 1)
                try:
                    d_int = pow(e_int, -1, phi)
                    result["d"] = hex(d_int)
                    result["private_key_available"] = True
                    
                    if c:
                        c_int = int(c, 0)
                        m_int = pow(c_int, d_int, n_int)
                        result["plaintext"] = m_int.to_bytes((m_int.bit_length() + 7) // 8, 'big').decode('utf-8', errors='ignore')
                except ValueError:
                    result["error"] = "e and phi not coprime"
            
            return result
            
        except Exception as e:
            return {"error": str(e)}
    
    @staticmethod
    def aes_analysis(ciphertext: str, key: Optional[str] = None,
                     iv: Optional[str] = None, mode: Optional[str] = None) -> Dict[str, Any]:
        result = {"mode_guess": None, "vulnerabilities": []}
        
        ct_bytes = bytes.fromhex(ciphertext.replace(" ", ""))
        
        block_size = 16
        blocks = [ct_bytes[i:i+block_size] for i in range(0, len(ct_bytes), block_size)]
        unique_blocks = set(blocks)
        
        if len(blocks) != len(unique_blocks):
            result["vulnerabilities"].append("ECB mode detected (repeating blocks)")
            result["mode_guess"] = "ECB"
        
        if ct_bytes:
            pad_len = ct_bytes[-1]
            if pad_len <= 16 and all(b == pad_len for b in ct_bytes[-pad_len:]):
                result["vulnerabilities"].append("PKCS7 padding present - possible padding oracle")
        
        return result
    
    @staticmethod
    def xor_analysis(ciphertext: str, key_length: Optional[int] = None,
                     known_plaintext: Optional[str] = None) -> Dict[str, Any]:
        result = {}
        
        ct_clean = ciphertext.replace(" ", "")
        try:
            if all(c in "0123456789abcdefABCDEF" for c in ct_clean):
                ct_bytes = bytes.fromhex(ct_clean)
            else:
                ct_bytes = base64.b64decode(ct_clean)
        except:
            ct_bytes = ct_clean.encode()
        
        if known_plaintext:
            pt_bytes = known_plaintext.encode()
            key_guess = bytes([ct_bytes[i] ^ pt_bytes[i] for i in range(min(len(ct_bytes), len(pt_bytes)))])
            result["key_guess"] = key_guess.hex()
            result["key_guess_ascii"] = key_guess.decode('latin-1')
        
        return result
    
    @staticmethod
    def hash_identify(hash_value: str, plaintext: Optional[str] = None) -> Dict[str, Any]:
        h = hash_value.strip()
        length = len(h)
        
        hash_types = {
            32: ["MD5", "MD4", "NTLM"],
            40: ["SHA1", "RIPEMD-160"],
            64: ["SHA-256", "SHA3-256"],
            128: ["SHA-512", "SHA3-512"]
        }
        
        result = {
            "possible_types": hash_types.get(length, ["Unknown"]),
            "length": length,
            "is_hex": all(c in "0123456789abcdefABCDEF" for c in h)
        }
        
        if plaintext and result["is_hex"]:
            for hash_type in result["possible_types"]:
                try:
                    if hash_type == "MD5":
                        computed = hashlib.md5(plaintext.encode()).hexdigest()
                    elif hash_type == "SHA-256":
                        computed = hashlib.sha256(plaintext.encode()).hexdigest()
                    else:
                        continue
                    
                    if computed.lower() == h.lower():
                        result["confirmed_type"] = hash_type
                        break
                except:
                    pass
        
        return result
    
    @staticmethod
    def decode_various(data: str, encoding_type: str = "auto") -> Dict[str, Any]:
        results = {}
        
        try:
            decoded = base64.b64decode(data)
            results["base64"] = decoded.decode('utf-8', errors='ignore')
        except:
            pass
        
        try:
            decoded = bytes.fromhex(data.replace(" ", "").replace("0x", ""))
            results["hex"] = decoded.decode('utf-8', errors='ignore')
        except:
            pass
        
        try:
            from urllib.parse import unquote
            results["url"] = unquote(data)
        except:
            pass
        
        try:
            results["rot13"] = codecs.decode(data, 'rot_13')
        except:
            pass
        
        return results
    
    @staticmethod
    def classical_cipher(ciphertext: str, cipher_type: str = "auto", key_hint: Optional[str] = None) -> Dict[str, Any]:
        results = {}
        
        if cipher_type in ["auto", "caesar"]:
            shifts = {}
            for shift in range(26):
                decrypted = "".join([chr((ord(c) - ord('a') - shift) % 26 + ord('a')) if c.isalpha() else c for c in ciphertext.lower()])
                shifts[shift] = decrypted
            results["caesar"] = shifts
        
        if cipher_type in ["auto", "atbash"]:
            atbash_table = str.maketrans("abcdefghijklmnopqrstuvwxyz", "zyxwvutsrqponmlkjihgfedcba")
            results["atbash"] = ciphertext.lower().translate(atbash_table)
        
        return results
    
    @staticmethod
    def lattice_attack(n: str, partial_message: Optional[str] = None, exponent: int = 3) -> Dict[str, Any]:
        return {
            "note": "Lattice attacks require SageMath",
            "applicable_attacks": ["Coppersmith's method", "Boneh-Durfee attack"],
            "requirements": "SageMath with Coppersmith implementation"
        }
    
    @staticmethod
    def solve_linear_equations(equations: List[str], variables: List[str], modulus: int = 0) -> Dict[str, Any]:
        return {"note": "Linear algebra solver - use numpy/sagemath for complex systems"}


class BuiltinWebTools:
    """内置 Web 安全工具 (fallback)"""
    
    @staticmethod
    def analyze_source_code(file_path: str, language: str = "auto") -> Dict[str, Any]:
        try:
            with open(file_path, 'r', errors='ignore') as f:
                content = f.read()
            
            if language == "auto":
                if file_path.endswith('.php'):
                    language = "php"
                elif file_path.endswith('.py'):
                    language = "python"
                elif file_path.endswith('.js'):
                    language = "javascript"
                elif file_path.endswith('.java'):
                    language = "java"
                else:
                    language = "unknown"
            
            dangerous_patterns = {
                "php": ["eval(", "exec(", "system(", "shell_exec(", "passthru(", "file_get_contents($_", "include($_", "require($_", "unserialize(", "assert("],
                "python": ["eval(", "exec(", "os.system(", "subprocess.call(", "pickle.loads(", "yaml.load(", "input(", "__import__("],
                "javascript": ["eval(", "Function(", "setTimeout(", "setInterval(", "child_process", "require('child_process')"],
                "java": ["Runtime.getRuntime().exec(", "ProcessBuilder(", "ObjectInputStream(", "readObject("]
            }
            
            found_patterns = []
            for pattern in dangerous_patterns.get(language, []):
                if pattern in content:
                    count = content.count(pattern)
                    found_patterns.append({"pattern": pattern, "count": count})
            
            return {
                "language": language,
                "lines": len(content.split('\n')),
                "dangerous_patterns": found_patterns,
                "risk_level": "HIGH" if len(found_patterns) > 5 else "MEDIUM" if len(found_patterns) > 2 else "LOW"
            }
        except Exception as e:
            return {"error": str(e)}
    
    @staticmethod
    def check_sql_injection(code_snippet: str, db_type: str = "mysql") -> Dict[str, Any]:
        vulnerable_patterns = [
            r'["\'].*\$.*["\']',
            r'\+.*\+',
            r'format.*\(.*%',
            r'f["\'].*\{.*\}.*["\']',
        ]
        
        findings = []
        for pattern in vulnerable_patterns:
            if re.search(pattern, code_snippet):
                findings.append(pattern)
        
        return {
            "vulnerable": len(findings) > 0,
            "patterns_found": findings,
            "recommendation": "Use parameterized queries or prepared statements"
        }
    
    @staticmethod
    def check_xss(code_snippet: str, context: str = "html") -> Dict[str, Any]:
        dangerous = ["innerHTML", "document.write", "eval(", "location.href", "document.cookie"]
        found = [d for d in dangerous if d in code_snippet]
        
        return {
            "vulnerable": len(found) > 0,
            "dangerous_functions": found,
            "context": context
        }
    
    @staticmethod
    def check_ssrf(code_snippet: str, url_params: List[str] = None) -> Dict[str, Any]:
        dangerous = ["curl", "file_get_contents", "requests.get", "urllib", "http.Client"]
        found = [d for d in dangerous if d in code_snippet]
        
        bypasses = ["localhost", "127.0.0.1", "0.0.0.0", "::1", "169.254.169.254"]
        
        return {
            "vulnerable": len(found) > 0,
            "dangerous_functions": found,
            "potential_bypasses": bypasses,
            "recommendation": "Implement URL whitelist and validate input"
        }
    
    @staticmethod
    def check_deserialization(code_snippet: str, language: str = "php") -> Dict[str, Any]:
        dangerous = {
            "php": ["unserialize", "ObjectInjection"],
            "python": ["pickle.loads", "yaml.load", "marshal.loads"],
            "java": ["ObjectInputStream", "readObject"]
        }
        
        found = [d for d in dangerous.get(language, []) if d in code_snippet]
        return {
            "vulnerable": len(found) > 0,
            "dangerous_functions": found,
            "gadget_chains": "Check for known gadget chains"
        }
    
    @staticmethod
    def check_file_upload(code_snippet: str, allowed_extensions: List[str] = None) -> Dict[str, Any]:
        bypasses = ["%00", "...", "..", ".php.", ".phtml", ".phar", ".htaccess"]
        found_bypasses = [b for b in bypasses if b in code_snippet]
        
        checks = {
            "extension_check": "strrchr" in code_snippet or "pathinfo" in code_snippet or "split" in code_snippet,
            "mime_check": "mime" in code_snippet.lower() or "content-type" in code_snippet.lower(),
            "content_check": "getimagesize" in code_snippet or "fileinfo" in code_snippet
        }
        
        return {
            "potential_bypasses": found_bypasses,
            "checks_implemented": checks,
            "recommendations": ["Whitelist extensions", "Check MIME type", "Rename uploaded files", "Store outside web root"]
        }
    
    @staticmethod
    def extract_endpoints(code: str, framework: str = "auto") -> Dict[str, Any]:
        patterns = {
            "flask": r'@app\.route\([\'"]([^\'"]+)[\'"]\)',
            "django": r'path\([\'"]([^\'"]+)[\'"]\s*,',
            "express": r'\.(get|post|put|delete)\([\'"]([^\'"]+)[\'"]\)',
            "spring": r'@(Get|Post|Put|Delete|Request)Mapping\([\'"]([^\'"]+)[\'"]\)',
        }
        
        endpoints = []
        for fw, pattern in patterns.items():
            matches = re.findall(pattern, code)
            endpoints.extend(matches)
        
        return {
            "endpoints": endpoints[:50],
            "count": len(endpoints)
        }
    
    @staticmethod
    def analyze_http_headers(headers: str) -> Dict[str, Any]:
        security_headers = {
            "X-Frame-Options": "missing",
            "X-Content-Type-Options": "missing",
            "X-XSS-Protection": "missing",
            "Content-Security-Policy": "missing",
            "Strict-Transport-Security": "missing",
            "Referrer-Policy": "missing"
        }
        
        for header in security_headers:
            if header in headers:
                security_headers[header] = "present"
        
        return {
            "security_headers": security_headers,
            "missing_count": sum(1 for v in security_headers.values() if v == "missing")
        }
    
    @staticmethod
    def generate_payload(vuln_type: str, target: str, command: str = "id") -> Dict[str, Any]:
        payloads = {
            "sql_injection": {
                "basic": "' OR '1'='1",
                "union": "' UNION SELECT null,null,null-- ",
                "blind": "' AND SLEEP(5)-- ",
            },
            "xss": {
                "basic": "<script>alert(1)</script>",
                "image": "\"><img src=x onerror=alert(1)>",
                "polyglot": "'\"><svg/onload=alert(1)>",
            },
            "command_injection": {
                "basic": f"; {command};",
                "pipe": f"| {command}",
                "backtick": f"`{command}`",
            },
            "ssrf": {
                "localhost": "http://localhost/",
                "internal": "http://169.254.169.254/latest/meta-data/",
                "file": "file:///etc/passwd",
            },
            "lfi": {
                "basic": "../../../../etc/passwd",
                "php_filter": "php://filter/read=convert.base64-encode/resource=index.php",
                "data": "data://text/plain,<?php system('id');?>",
            }
        }
        
        return {
            "vuln_type": vuln_type,
            "payloads": payloads.get(vuln_type, {}),
            "target": target
        }
    
    @staticmethod
    def check_jwt(token: str, secret: Optional[str] = None) -> Dict[str, Any]:
        try:
            parts = token.split('.')
            if len(parts) != 3:
                return {"error": "Invalid JWT format"}
            
            header = json.loads(base64.urlsafe_b64decode(parts[0] + '=='))
            payload = json.loads(base64.urlsafe_b64decode(parts[1] + '=='))
            
            vulnerabilities = []
            if header.get('alg') == 'none':
                vulnerabilities.append("Algorithm 'none' attack possible")
            
            return {
                "header": header,
                "payload": payload,
                "vulnerabilities": vulnerabilities,
                "algorithm": header.get('alg')
            }
        except Exception as e:
            return {"error": str(e)}


class BuiltinReverseTools:
    """内置逆向工程工具 (fallback)"""
    
    @staticmethod
    def analyze_binary(binary_path: str, deep_analysis: bool = False) -> Dict[str, Any]:
        try:
            result = subprocess.run(
                ["file", binary_path],
                capture_output=True, text=True, timeout=5
            )
            file_info = result.stdout.strip()
            
            arch = "unknown"
            if "x86-64" in file_info:
                arch = "x86-64"
            elif "80386" in file_info:
                arch = "x86"
            elif "ARM" in file_info:
                arch = "ARM"
            
            symbols = []
            try:
                nm_result = subprocess.run(
                    ["nm", binary_path],
                    capture_output=True, text=True, timeout=5
                )
                if nm_result.returncode == 0:
                    lines = nm_result.stdout.strip().split('\n')
                    symbols = [line.split()[-1] for line in lines if ' T ' in line or ' D ' in line][:20]
            except:
                pass
            
            return {
                "file_info": file_info,
                "architecture": arch,
                "is_stripped": "stripped" in file_info,
                "is_dynamically_linked": "dynamically linked" in file_info,
                "symbols": symbols,
                "entry_points": symbols[:5] if symbols else ["main", "start"]
            }
        except Exception as e:
            return {"error": str(e)}
    
    @staticmethod
    def decompile_function(binary_path: str, function_name: str = "main", architecture: str = "auto") -> str:
        try:
            result = subprocess.run(
                ["objdump", "-d", "-M", "intel", binary_path],
                capture_output=True, text=True, timeout=10
            )
            output = result.stdout
            
            pattern = rf"<{function_name}>:.*?\n(?:\s+[0-9a-f]+:.*?\n)+"
            match = re.search(pattern, output, re.DOTALL)
            
            if match:
                return match.group(0)
            return f"Function {function_name} not found"
        except Exception as e:
            return f"Error: {e}"
    
    @staticmethod
    def extract_strings(binary_path: str, encoding: str = "utf-8", min_length: int = 4) -> Dict[str, Any]:
        try:
            result = subprocess.run(
                ["strings", "-n", str(min_length), binary_path],
                capture_output=True, text=True, timeout=10
            )
            lines = result.stdout.strip().split('\n')
            
            urls = [l for l in lines if l.startswith('http') or '://' in l]
            paths = [l for l in lines if l.startswith('/') or l.startswith('./')]
            flags = [l for l in lines if 'flag' in l.lower() or 'ctf' in l.lower()]
            
            return {
                "total": len(lines),
                "samples": lines[:50],
                "urls": urls[:10],
                "paths": paths[:10],
                "potential_flags": flags[:10]
            }
        except Exception as e:
            return {"error": str(e)}
    
    @staticmethod
    def analyze_imports_exports(binary_path: str) -> Dict[str, Any]:
        try:
            result = subprocess.run(
                ["readelf", "-s", binary_path],
                capture_output=True, text=True, timeout=5
            )
            lines = result.stdout.strip().split('\n')
            
            imports = []
            exports = []
            
            for line in lines:
                if "FUNC" in line and "GLOBAL" in line:
                    parts = line.split()
                    if len(parts) > 7:
                        name = parts[-1]
                        if name.startswith('_') or name in ['system', 'execve', 'open', 'read', 'write', 'printf', 'scanf']:
                            imports.append(name)
                        else:
                            exports.append(name)
            
            return {
                "imports": imports[:20],
                "exports": exports[:20],
                "suspicious": [i for i in imports if i in ['system', 'execve', 'popen', 'sprintf', 'strcpy']]
            }
        except Exception as e:
            return {"error": str(e)}
    
    @staticmethod
    def check_packing(binary_path: str) -> Dict[str, Any]:
        packers = {
            "UPX": [b"UPX0", b"UPX1", b"UPX!"],
            "VMProtect": [b"vmp0", b"vmp1"],
            "Themida": [b"Enigma"],
        }
        
        try:
            with open(binary_path, 'rb') as f:
                content = f.read(4096)
                
                detected = []
                for packer, signatures in packers.items():
                    for sig in signatures:
                        if sig in content:
                            detected.append(packer)
                            break
                
                entropy = 0
                if len(content) > 0:
                    for b in range(256):
                        p = content.count(bytes([b])) / len(content)
                        if p > 0:
                            entropy -= p * math.log2(p)
                
                return {
                    "detected_packers": list(set(detected)),
                    "entropy": round(entropy, 4),
                    "is_likely_packed": entropy > 7.0 or len(detected) > 0,
                    "recommendation": "Use UPX -d to unpack UPX, or x64dbg/OllyDbg for dynamic analysis"
                }
        except Exception as e:
            return {"error": str(e)}
    
    @staticmethod
    def analyze_dotnet(file_path: str) -> Dict[str, Any]:
        return {
            "note": "Use dnSpy, ILSpy, or dotPeek for .NET analysis",
            "tools": ["dnSpy", "ILSpy", "dotPeek", "de4dot"]
        }
    
    @staticmethod
    def analyze_java(file_path: str, decompile: bool = True) -> Dict[str, Any]:
        return {
            "note": "Use jd-gui, CFR, or fernflower for Java decompilation",
            "tools": ["jd-gui", "cfr", "fernflower", "procyon"]
        }
    
    @staticmethod
    def analyze_apk(apk_path: str) -> Dict[str, Any]:
        try:
            result = subprocess.run(
                ["aapt", "dump", "badging", apk_path],
                capture_output=True, text=True, timeout=10
            )
            
            package_info = {}
            permissions = []
            
            for line in result.stdout.split('\n'):
                if line.startswith("package:"):
                    match = re.search(r"name='([^']+)'", line)
                    if match:
                        package_info["name"] = match.group(1)
                elif line.startswith("uses-permission:"):
                    match = re.search(r"name='([^']+)'", line)
                    if match:
                        permissions.append(match.group(1))
            
            return {
                "package_info": package_info,
                "permissions": permissions[:20],
                "tools": ["apktool", "jadx", "dex2jar", "frida"]
            }
        except Exception as e:
            return {"error": str(e), "note": "Install aapt/android-tools for APK analysis"}
    
    @staticmethod
    def find_crypto_constants(binary_path: str) -> Dict[str, Any]:
        return {
            "note": "Use FindCrypt plugin in IDA/Ghidra",
            "tools": ["FindCrypt", "IDA Signatures", "Ghidra FindCrypt"]
        }
    
    @staticmethod
    def trace_execution(binary_path: str, input_data: Optional[str] = None) -> Dict[str, Any]:
        return {
            "note": "Dynamic analysis requires running the binary",
            "tools": ["strace", "ltrace", "gdb", "x64dbg"],
            "commands": {
                "strace": f"strace -f -o trace.log ./{binary_path}",
                "gdb": f"gdb -batch -ex 'run' -ex 'bt' --args ./{binary_path}"
            }
        }


class BuiltinMiscTools:
    """内置 Misc 工具 (fallback)"""
    
    @staticmethod
    def analyze_pcap(pcap_path: str, filter: Optional[str] = None, extract_data: bool = True) -> Dict[str, Any]:
        try:
            cmd = ["tshark", "-r", pcap_path, "-q", "-z", "io,phs"]
            if filter:
                cmd.extend(["-Y", filter])
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            
            stats_cmd = ["capinfos", pcap_path]
            stats_result = subprocess.run(stats_cmd, capture_output=True, text=True, timeout=10)
            
            return {
                "statistics": stats_result.stdout if stats_result.returncode == 0 else "N/A",
                "protocol_hierarchy": result.stdout if result.returncode == 0 else "N/A",
                "recommendation": "Use Wireshark for GUI analysis"
            }
        except Exception as e:
            return {"error": str(e), "note": "Install Wireshark/tshark for pcap analysis"}
    
    @staticmethod
    def extract_streams(pcap_path: str, protocol: str = "tcp", reassemble: bool = True) -> Dict[str, Any]:
        return {
            "note": f"Use Wireshark to follow {protocol.upper()} streams"
        }
    
    @staticmethod
    def analyze_protocol(pcap_path: str, protocol: str = "http") -> Dict[str, Any]:
        return {
            "protocol": protocol,
            "note": f"Use tshark -r {pcap_path} -Y {protocol} for analysis"
        }
    
    @staticmethod
    def extract_files(pcap_path: str, file_types: List[str] = None) -> Dict[str, Any]:
        return {
            "note": "Use Wireshark: File -> Export Objects -> HTTP"
        }
    
    @staticmethod
    def analyze_image(image_path: str, extract_all: bool = False) -> Dict[str, Any]:
        # 尝试使用 PIL 进行分析
        try:
            from PIL import Image
            import numpy as np
            
            img = Image.open(image_path)
            result = {
                "format": img.format,
                "mode": img.mode,
                "size": img.size,
                "steganography": []
            }
            
            if img.mode in ['RGB', 'RGBA', 'L']:
                pixels = np.array(img)
                lsb = (pixels & 1).flatten()
                lsb_bytes = np.packbits(lsb[:len(lsb)//8*8])
                text = lsb_bytes.tobytes()[:100]
                
                try:
                    decoded = text.decode('ascii', errors='ignore')
                    if decoded.isprintable() and len(decoded) > 10:
                        result["steganography"].append({
                            "type": "LSB",
                            "preview": decoded,
                            "confidence": "high" if "flag" in decoded.lower() else "medium"
                        })
                except:
                    pass
            
            return result
        except ImportError:
            return {"note": "Install Pillow for image analysis: pip install Pillow"}
        except Exception as e:
            return {"error": str(e)}
    
    @staticmethod
    def analyze_audio(audio_path: str, visualize: bool = False) -> Dict[str, Any]:
        return {
            "note": "Use Audacity or Sonic Visualiser for audio analysis"
        }
    
    @staticmethod
    def extract_archive(archive_path: str, password: Optional[str] = None) -> Dict[str, Any]:
        result = {"files": [], "encrypted": False, "method": None}
        
        try:
            if archive_path.endswith('.zip'):
                import zipfile
                with zipfile.ZipFile(archive_path, 'r') as zf:
                    result["encrypted"] = any(info.flag_bits & 0x1 for info in zf.infolist())
                    if password:
                        zf.extractall(pwd=password.encode())
                    else:
                        zf.extractall()
                    result["files"] = zf.namelist()
                    result["method"] = "zip"
            
            elif archive_path.endswith(('.tar', '.gz', '.tgz', '.bz2')):
                import tarfile
                with tarfile.open(archive_path, 'r:*') as tf:
                    tf.extractall()
                    result["files"] = tf.getnames()
                    result["method"] = "tar"
            
            return result
        except Exception as e:
            return {"error": str(e)}
    
    @staticmethod
    def analyze_pdf(pdf_path: str, extract_js: bool = True) -> Dict[str, Any]:
        try:
            with open(pdf_path, 'rb') as f:
                content = f.read()
            
            js_detected = b"/JavaScript" in content or b"/JS" in content
            objects = re.findall(rb'(\d+) 0 obj', content)
            embedded = b"/EmbeddedFile" in content
            
            return {
                "objects": len(set(objects)),
                "javascript": js_detected,
                "embedded_files": embedded,
                "suspicious": js_detected or embedded,
                "tools": ["pdf-parser", "peepdf", "qpdf", "pdfid"]
            }
        except Exception as e:
            return {"error": str(e)}
    
    @staticmethod
    def analyze_memory_dump(dump_path: str, profile: str = "Win7SP1x64") -> Dict[str, Any]:
        return {
            "note": "Install volatility3 for memory forensics: pip install volatility3",
            "tools": ["Volatility3", "Rekall", "MemProcFS"]
        }
    
    @staticmethod
    def decode_various(data: str, types: List[str] = None) -> Dict[str, Any]:
        if types is None:
            types = ["base64", "hex", "rot13", "url", "ascii85", "uuencode"]
        
        results = {}
        
        for enc_type in types:
            try:
                if enc_type == "base64":
                    decoded = base64.b64decode(data)
                    results["base64"] = decoded.decode('utf-8', errors='ignore')
                
                elif enc_type == "hex":
                    decoded = bytes.fromhex(data.replace(" ", "").replace("0x", ""))
                    results["hex"] = decoded.decode('utf-8', errors='ignore')
                
                elif enc_type == "rot13":
                    results["rot13"] = codecs.decode(data, 'rot_13')
                
                elif enc_type == "url":
                    from urllib.parse import unquote
                    results["url"] = unquote(data)
                
                elif enc_type == "ascii85":
                    decoded = base64.a85decode(data)
                    results["ascii85"] = decoded.decode('utf-8', errors='ignore')
                
            except Exception as e:
                results[f"{enc_type}_error"] = str(e)
        
        return results


# ==================== 工具映射 ====================

_TOOL_CLASSES = {
    "pwn": _EXTERNAL_TOOLS["PwnTools"] if _EXTERNAL_TOOLS["PwnTools"] else BuiltinPwnTools,
    "crypto": _EXTERNAL_TOOLS["CryptoTools"] if _EXTERNAL_TOOLS["CryptoTools"] else BuiltinCryptoTools,
    "web": _EXTERNAL_TOOLS["WebTools"] if _EXTERNAL_TOOLS["WebTools"] else BuiltinWebTools,
    "reverse": _EXTERNAL_TOOLS["ReverseTools"] if _EXTERNAL_TOOLS["ReverseTools"] else BuiltinReverseTools,
    "misc": _EXTERNAL_TOOLS["MiscTools"] if _EXTERNAL_TOOLS["MiscTools"] else BuiltinMiscTools,
}

# ==================== 统一工具 API ====================

def get_all_tools() -> Dict[str, List[Dict[str, Any]]]:
    """获取所有工具，按类别分组"""
    tools = {
        "pwn": [],
        "crypto": [],
        "web": [],
        "reverse": [],
        "misc": []
    }
    
    for category, cls in _TOOL_CLASSES.items():
        if hasattr(cls, 'get_all_tools'):
            tools[category] = cls.get_all_tools()
        else:
            # 动态获取所有静态方法
            methods = [m for m in dir(cls) if not m.startswith('_') and callable(getattr(cls, m))]
            for method_name in methods:
                tools[category].append({
                    "type": "function",
                    "function": {
                        "name": method_name,
                        "description": f"{category.upper()} tool: {method_name}",
                        "parameters": {"type": "object", "properties": {}}
                    }
                })
    
    return tools


def get_tool_methods(category: str) -> List[str]:
    """获取指定类别的所有工具方法名"""
    cls = _TOOL_CLASSES.get(category.lower())
    if not cls:
        return []
    
    methods = []
    for name in dir(cls):
        if not name.startswith('_') and callable(getattr(cls, name)):
            methods.append(name)
    return methods


def execute_tool(category: str, tool_name: str, **kwargs) -> Any:
    """执行指定工具"""
    cls = _TOOL_CLASSES.get(category.lower())
    if not cls:
        return {"error": f"Unknown category: {category}"}
    
    if not hasattr(cls, tool_name):
        return {"error": f"Unknown tool: {tool_name}"}
    
    method = getattr(cls, tool_name)
    
    try:
        return method(**kwargs)
    except TypeError as e:
        # 尝试不传参数
        try:
            return method()
        except:
            return {"error": str(e)}


def get_tool_info(category: str, tool_name: str) -> Optional[Dict[str, Any]]:
    """获取工具详细信息"""
    cls = _TOOL_CLASSES.get(category.lower())
    if not cls or not hasattr(cls, tool_name):
        return None
    
    method = getattr(cls, tool_name)
    
    # 从 docstring 提取信息
    doc = method.__doc__ or ""
    
    return {
        "category": category,
        "name": tool_name,
        "description": doc.strip().split('\n')[0] if doc else "",
        "full_doc": doc,
        "source": "external" if _external_tools_available else "builtin"
    }


# ==================== 导出信息 ====================

def get_tools_status() -> Dict[str, Any]:
    """获取工具模块状态"""
    return {
        "external_tools_available": _external_tools_available,
        "categories": list(_TOOL_CLASSES.keys()),
        "total_tools": sum(len(get_tool_methods(cat)) for cat in _TOOL_CLASSES.keys())
    }
