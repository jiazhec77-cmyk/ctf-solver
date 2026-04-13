#!/usr/bin/env python3
"""
CTF-Solver Skills 模块基类
========================
所有 CTF Skills 的基类，定义标准化接口
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Type
import inspect


@dataclass
class SkillInfo:
    """Skill 信息"""
    name: str
    description: str
    category: str
    version: str = "1.0.0"
    author: str = "CTF-Solver"
    tags: List[str] = field(default_factory=list)
    examples: List[Dict[str, str]] = field(default_factory=list)


@dataclass
class SkillCommand:
    """Skill 命令定义"""
    name: str
    description: str
    command: str
    args: List[Dict[str, Any]] = field(default_factory=list)
    category: str = "general"
    requires_input: bool = False


class BaseSkill(ABC):
    """Skill 基类"""
    
    # 子类必须定义
    skill_info: SkillInfo
    commands: List[SkillCommand]
    
    @abstractmethod
    def execute(self, command_name: str, **kwargs) -> Dict[str, Any]:
        """执行 Skill 命令"""
        pass
    
    @abstractmethod
    def get_commands(self) -> List[SkillCommand]:
        """获取所有可用命令"""
        pass
    
    @abstractmethod
    def validate_input(self, command_name: str, **kwargs) -> tuple[bool, Optional[str]]:
        """验证输入参数"""
        pass
    
    def get_info(self) -> SkillInfo:
        """获取 Skill 信息"""
        return self.skill_info
    
    def get_command_info(self, command_name: str) -> Optional[SkillCommand]:
        """获取特定命令信息"""
        for cmd in self.commands:
            if cmd.name == command_name:
                return cmd
        return None
    
    def list_commands(self) -> List[str]:
        """列出所有命令名"""
        return [cmd.name for cmd in self.commands]
    
    @staticmethod
    def format_output(result: Dict[str, Any], format: str = "text") -> str:
        """格式化输出"""
        if format == "json":
            import json
            return json.dumps(result, indent=2, ensure_ascii=False)
        elif format == "markdown":
            lines = []
            for key, value in result.items():
                if isinstance(value, (list, dict)):
                    lines.append(f"**{key}**:")
                    lines.append(f"```\n{value}\n```")
                else:
                    lines.append(f"**{key}**: {value}")
            return "\n".join(lines)
        else:
            lines = []
            for key, value in result.items():
                lines.append(f"{key}: {value}")
            return "\n".join(lines)


def register_skill(skill_class: Type[BaseSkill]) -> Type[BaseSkill]:
    """Skill 注册装饰器"""
    # 可以在这里添加注册逻辑
    return skill_class
