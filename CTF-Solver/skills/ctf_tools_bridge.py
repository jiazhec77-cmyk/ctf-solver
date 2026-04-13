# -*- coding: utf-8 -*-
"""
CTF Tools Bridge - 将 ctf-ai-agent 的工具暴露给 Dashboard 后端
桥接 /Users/a1234/ctf-ai-agent/ctf_agent/tools/tools.py 中的所有工具
"""

import sys
import importlib
from typing import Any, Dict, List, Optional

# 工具路径
TOOLS_MODULE_PATH = '/Users/a1234/ctf-ai-agent/ctf_agent/tools/tools.py'


class CTFToolsBridge:
    """
    CTF 工具桥接层
    将 ctf-ai-agent 中的工具暴露给 CTF-Solver Dashboard
    不继承 BaseSkill，因为这是桥接层而非独立 Skill
    """

    def __init__(self):
        self._tools_module: Optional[Any] = None
        self._tools_loaded: bool = False
        self._load_error: Optional[str] = None
        self._categories = ["pwn", "crypto", "web", "reverse", "misc"]
        self._try_load_tools()

    def _try_load_tools(self):
        """尝试加载外部 tools 模块"""
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location("ctf_tools", TOOLS_MODULE_PATH)
            if spec is None or spec.loader is None:
                self._load_error = f"无法加载模块规范: {TOOLS_MODULE_PATH}"
                return

            self._tools_module = importlib.util.module_from_spec(spec)
            sys.modules["ctf_tools"] = self._tools_module
            spec.loader.exec_module(self._tools_module)
            self._tools_loaded = True
        except FileNotFoundError:
            self._load_error = f"tools.py 未找到: {TOOLS_MODULE_PATH}\n请确认 ctf-ai-agent 项目路径是否正确"
        except Exception as e:
            self._load_error = f"加载 tools.py 失败: {str(e)}"

    def is_available(self) -> bool:
        """检查工具是否可用"""
        return self._tools_loaded

    def get_load_error(self) -> Optional[str]:
        """获取加载错误信息"""
        return self._load_error

    def get_categories(self) -> List[str]:
        """返回所有工具分类"""
        return self._categories

    def get_all_tool_definitions(self) -> Dict[str, Any]:
        """
        返回所有方向（pwn/crypto/web/reverse/misc）的工具 JSON Schema
        """
        if not self._tools_loaded:
            return {
                "available": False,
                "error": self._load_error or "工具模块未加载",
                "hint": "请确保 /Users/a1234/ctf-ai-agent/ctf_agent/tools/tools.py 存在"
            }

        result = {
            "available": True,
            "categories": {},
            "total_count": 0,
        }

        for category in self._categories:
            # 尝试从 tools 模块获取对应分类的工具
            tools = self._get_category_tools(category)
            result["categories"][category] = tools
            result["total_count"] += len(tools)

        return result

    def _get_category_tools(self, category: str) -> List[Dict[str, Any]]:
        """获取指定分类的工具定义"""
        if not self._tools_loaded or self._tools_module is None:
            return []

        # 尝试不同的属性名模式
        patterns = [
            f"{category}_tools",
            f"{category}",
            f"get_{category}_tools",
            f"register_{category}_tools",
        ]

        tools = []
        for attr_name in patterns:
            if hasattr(self._tools_module, attr_name):
                attr = getattr(self._tools_module, attr_name)
                # 如果是函数，尝试调用
                if callable(attr):
                    try:
                        result = attr()
                        if isinstance(result, list):
                            tools = result
                            break
                        elif isinstance(result, dict):
                            tools = [result]
                            break
                    except TypeError:
                        # 函数需要参数，不调用
                        pass
                elif isinstance(attr, (list, dict)):
                    tools = attr if isinstance(attr, list) else [attr]
                    break

        # 如果还是空的，尝试从 __all__ 或全局注册表获取
        if not tools:
            if hasattr(self._tools_module, 'TOOL_REGISTRY'):
                registry = getattr(self._tools_module, 'TOOL_REGISTRY')
                if isinstance(registry, dict) and category in registry:
                    tools = registry[category] if isinstance(registry[category], list) else [registry[category]]
            elif hasattr(self._tools_module, 'ALL_TOOLS'):
                all_tools = getattr(self._tools_module, 'ALL_TOOLS')
                if isinstance(all_tools, list):
                    tools = [t for t in all_tools if isinstance(t, dict) and t.get('category') == category]

        # 标准化为 JSON Schema 格式
        standardized = []
        for tool in tools:
            if isinstance(tool, dict):
                standardized.append({
                    "name": tool.get("name", "unknown"),
                    "description": tool.get("description", ""),
                    "category": category,
                    "tags": tool.get("tags", []),
                    "parameters": tool.get("parameters", []),
                    "examples": tool.get("examples", []),
                })
            elif isinstance(tool, str):
                standardized.append({
                    "name": tool,
                    "description": f"{category} 工具: {tool}",
                    "category": category,
                    "tags": [category],
                    "parameters": [],
                })

        return standardized

    def call_tool(self, category: str, tool_name: str, **params) -> Dict[str, Any]:
        """
        调用指定工具并返回结果
        """
        if not self._tools_loaded:
            return {
                "success": False,
                "error": self._load_error or "工具模块未加载",
                "hint": "请确保 ctf-ai-agent tools.py 可用",
            }

        if category not in self._categories:
            return {
                "success": False,
                "error": f"未知分类: {category}，可用: {', '.join(self._categories)}",
            }

        try:
            # 尝试多种调用模式
            # 模式1: tool_function(category, tool_name, **params)
            if hasattr(self._tools_module, 'call_tool'):
                result = self._tools_module.call_tool(category, tool_name, **params)
                return {"success": True, "result": result}

            # 模式2: category_tools[tool_name] 或类似
            module_attrs = dir(self._tools_module)
            for attr in module_attrs:
                if category in attr or 'tool' in attr.lower():
                    obj = getattr(self._tools_module, attr)
                    if isinstance(obj, dict) and tool_name in obj:
                        result = obj[tool_name](**params)
                        return {"success": True, "result": result}

            # 模式3: 函数直接存在
            func_name = f"{tool_name}_tool" if not tool_name.endswith("_tool") else tool_name
            if hasattr(self._tools_module, func_name):
                func = getattr(self._tools_module, func_name)
                if callable(func):
                    result = func(**params)
                    return {"success": True, "result": result}

            return {
                "success": False,
                "error": f"未找到工具: {category}/{tool_name}",
                "available_tools_hint": list(self._get_category_tools(category)),
            }

        except Exception as e:
            return {
                "success": False,
                "error": f"调用工具 {category}/{tool_name} 时出错: {str(e)}",
                "traceback": str(e),
            }

    def get_tool_info(self, category: str, tool_name: str) -> Dict[str, Any]:
        """获取指定工具的详细信息"""
        tools = self._get_category_tools(category)
        for tool in tools:
            if tool.get("name") == tool_name:
                return {"success": True, "tool": tool}
        return {
            "success": False,
            "error": f"未找到工具: {category}/{tool_name}",
        }

    def list_tools(self, category: Optional[str] = None) -> Dict[str, Any]:
        """列出工具"""
        if category:
            if category not in self._categories:
                return {"success": False, "error": f"未知分类: {category}"}
            tools = self._get_category_tools(category)
            return {"success": True, "category": category, "tools": tools, "count": len(tools)}
        else:
            all_tools = {}
            for cat in self._categories:
                all_tools[cat] = self._get_category_tools(cat)
            return {
                "success": True,
                "categories": all_tools,
                "total": sum(len(v) for v in all_tools.values()),
            }
