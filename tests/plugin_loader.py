"""按编号加载 `plugins/` 或 `examples/` 下的脚本模块，避免多个 `main.py` 在 `sys.modules` 中冲突。"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parent.parent
_LOADED: dict[tuple[str, str], ModuleType] = {}


def load_plugin_module(plugin_id: str, module_name: str = "main") -> ModuleType:
    """加载并返回 `plugins/<plugin_id>/<module_name>.py`（或 `examples/` 下同名示例）模块实例。"""
    key = (plugin_id, module_name)
    if key in _LOADED:
        return _LOADED[key]
    script_path = REPO_ROOT / "plugins" / plugin_id / f"{module_name}.py"
    if not script_path.is_file():
        script_path = REPO_ROOT / "examples" / plugin_id / f"{module_name}.py"
    safe_id = plugin_id.replace("-", "_")
    qual_name = f"_solen_plugin_{safe_id}_{module_name}"
    spec = importlib.util.spec_from_file_location(qual_name, script_path)
    if spec is None or spec.loader is None:
        msg = f"无法加载插件脚本：{script_path}"
        raise RuntimeError(msg)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[qual_name] = mod
    # 模拟 SDK --boot 为入口提供同目录模块的导入路径。
    sys.path.insert(0, str(script_path.parent))
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.path.pop(0)
    _LOADED[key] = mod
    return mod
