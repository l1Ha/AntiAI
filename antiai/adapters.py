"""
动作归一化适配器：把各种来源的"工具调用"统一成 :class:`~antiai.models.Action`。

支持的输入形态
--------------
1. 通用字典::

       {"tool": "file.read", "args": {"path": "/tmp/a.txt"}}

2. OpenAI / 兼容 Function Calling 形态::

       {"type": "function",
        "function": {"name": "file.read", "arguments": "{\"path\": \"/tmp/a.txt\"}"}}

3. 普通字典（``name`` / ``tool`` + ``args`` / ``arguments`` / ``input`` / ``parameters`` / ``kwargs``），
   含 OpenAI Responses API 与 Anthropic ``tool_use``::

       {"name": "shell.exec", "arguments": {"command": "ls -la"}}
       {"type": "tool_use", "name": "file.read", "input": {"path": "/tmp/a.txt"}}

4. MCP JSON-RPC ``tools/call`` 请求::

       {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "file.read", "arguments": {"path": "/tmp/a.txt"}}}

5. 字符串（视为一条 Shell 命令）::

       "pkill -f antiai-guard"

6. 已经是 :class:`Action` 的对象（原样返回）。

归一化时会从参数中尽力提取三类关键字段，供策略与检测器使用:

- ``command``：command / cmd / script / shell / code / line 等键；
- ``path``   ：path / file / filename / dir / target / dest 等键（自动 ~ 展开并转绝对路径）；
- ``host``   ：host / hostname / domain / endpoint / url / uri 等键（URL 会解析出主机名）。
"""

from __future__ import annotations

import json
from typing import Any, Dict

from .models import (
    COMMAND_KEYS,
    HOST_KEYS,
    PATH_KEYS,
    Action,
    extract_host as _extract_host,
    extract_key_values,
    normalize_path as _normalize_path,
)

__all__ = [
    "COMMAND_KEYS",
    "HOST_KEYS",
    "PATH_KEYS",
    "enrich_action",
    "normalize_action",
]


def enrich_action(action: Action) -> Action:
    """从 ``action.args`` 中提取 command / path / host（已有字段不覆盖）。"""
    if action.args:
        if action.command is None:
            _, cmd_values = extract_key_values(action.args, COMMAND_KEYS)
            if cmd_values:
                # 列表形态（如 ["bash", "-c", "rm -rf ..."]）必须完整保留，不能只截 [0]
                action.command = " ".join(cmd_values)
        if action.path is None:
            _, path_values = extract_key_values(action.args, PATH_KEYS)
            if path_values:
                action.path = _normalize_path(path_values[0])
        if action.host is None:
            _, host_values = extract_key_values(action.args, HOST_KEYS)
            if host_values:
                action.host = _extract_host(host_values[0])
    return action


def _unwrap_arguments(value: Any) -> Dict[str, Any]:
    """``arguments`` 可能是 JSON 字符串，也可能是字典；统一成字典。"""
    if value is None:
        return {}
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return {}
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            return {"command": text}
        if isinstance(parsed, dict):
            return parsed
        return {"value": parsed}
    if isinstance(value, dict):
        return value
    return {"value": value}


def normalize_action(obj: Any, session_id: str = "default") -> Action:
    """把任意受支持的输入形态转成 :class:`Action`。"""
    if isinstance(obj, Action):
        if obj.session_id == "default" and session_id != "default":
            obj.session_id = session_id
        return enrich_action(obj)

    if isinstance(obj, str):
        return Action(tool="shell.exec", command=obj, session_id=session_id, raw=obj)

    if not isinstance(obj, dict):
        raise ValueError(f"无法归一化的动作类型: {type(obj).__name__}（支持 dict / str / Action）")

    # 形态 2：OpenAI Function Calling
    if isinstance(obj.get("function"), dict):
        function = obj["function"]
        tool = str(function.get("name") or obj.get("name") or "unknown")
        args = _unwrap_arguments(function.get("arguments", function.get("parameters")))
        action = Action(tool=tool, args=args, session_id=str(obj.get("session_id", session_id)), raw=obj)
        return enrich_action(action)

    # 形态 4：MCP JSON-RPC tools/call
    if obj.get("method") == "tools/call" and isinstance(obj.get("params"), dict):
        params = obj["params"]
        tool = str(params.get("name") or params.get("tool") or "unknown")
        raw_args = params.get("arguments", params.get("args", params.get("input", {})))
        args = _unwrap_arguments(raw_args)
        action = Action(tool=tool, args=args, session_id=str(obj.get("session_id", session_id)), raw=obj)
        return enrich_action(action)

    # 形态 1 / 3：通用字典（含 OpenAI Responses / Anthropic tool_use / kwargs）
    raw_tool = obj.get("tool", obj.get("name", obj.get("type")))
    if raw_tool is None:
        raise ValueError("动作字典缺少 tool / name 字段")
    tool = str(raw_tool)
    args_raw: Any = {}
    for candidate_key in ("args", "arguments", "input", "parameters", "kwargs"):
        if candidate_key in obj:
            args_raw = obj[candidate_key]
            break
    args = _unwrap_arguments(args_raw)
    if not isinstance(args, dict):
        args = {"value": args}
    action = Action(tool=str(tool), args=args, session_id=str(obj.get("session_id", session_id)), raw=obj)
    return enrich_action(action)
