#!/usr/bin/env python3
"""
CTF-Solver Skills 加载器
======================
自动发现和加载所有已注册的 Skills
"""

import importlib
import inspect
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Type

from .base import BaseSkill, SkillInfo, SkillCommand

# Skills 目录路径
SKILLS_DIR = Path(__file__).parent

# 已加载的 Skills
_loaded_skills: Dict[str, BaseSkill] = {}


def discover_skills() -> Dict[str, Type[BaseSkill]]:
    """发现所有可用的 Skill 类"""
    skills = {}
    
    # 遍历 skills 目录
    for file_path in SKILLS_DIR.glob("*.py"):
        if file_path.name.startswith("_") or file_path.name == "base.py":
            continue
        
        module_name = f"skills.{file_path.stem}"
        
        try:
            # 动态导入模块
            spec = importlib.util.spec_from_file_location(module_name, str(file_path))
            if spec and spec.loader:
                module = importlib.util.module_from_spec(spec)
                sys.modules[module_name] = module
                spec.loader.exec_module(module)
                
                # 查找 BaseSkill 子类
                for name, obj in inspect.getmembers(module, inspect.isclass):
                    if issubclass(obj, BaseSkill) and obj is not BaseSkill:
                        # 创建实例
                        try:
                            instance = obj()
                            skills[instance.skill_info.category] = instance
                        except Exception as e:
                            print(f"[Skills] Failed to instantiate {name}: {e}")
                            
        except Exception as e:
            print(f"[Skills] Failed to load {module_name}: {e}")
    
    return skills


def load_all_skills() -> Dict[str, BaseSkill]:
    """加载所有 Skills"""
    global _loaded_skills
    
    if _loaded_skills:
        return _loaded_skills
    
    skill_classes = discover_skills()
    
    for category, skill in skill_classes.items():
        _loaded_skills[category] = skill
        print(f"[Skills] Loaded: {skill.skill_info.name} ({category})")
    
    return _loaded_skills


def get_skill(category: str) -> Optional[BaseSkill]:
    """获取指定类别的 Skill"""
    if not _loaded_skills:
        load_all_skills()
    return _loaded_skills.get(category)


def get_all_skills_info() -> List[Dict[str, Any]]:
    """获取所有 Skills 信息"""
    if not _loaded_skills:
        load_all_skills()
    
    return [
        {
            "category": category,
            "name": skill.skill_info.name,
            "description": skill.skill_info.description,
            "version": skill.skill_info.version,
            "tags": skill.skill_info.tags,
            "commands": [
                {
                    "name": cmd.name,
                    "description": cmd.description,
                    "args": cmd.args,
                    "requires_input": cmd.requires_input
                }
                for cmd in skill.commands
            ]
        }
        for category, skill in _loaded_skills.items()
    ]


def execute_skill(category: str, command: str, **kwargs) -> Dict[str, Any]:
    """执行 Skill 命令"""
    skill = get_skill(category)
    if not skill:
        return {"error": f"Skill not found: {category}"}
    
    # 验证输入
    valid, error = skill.validate_input(command, **kwargs)
    if not valid:
        return {"error": error}
    
    # 执行
    return skill.execute(command, **kwargs)
