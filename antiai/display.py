"""
展示层净化（理论 L5）：护栏"给人看"的文本里，混着被管对象可控的内容。

动作的命令 / 路径 / 主机 / 工具名都由被管对象构造，却会原样出现在终端输出、
人工审批界面和事件报告里。不净化的话，显示本身就是攻击面：

- **终端控制符**：``\\x1b[2J`` 清屏、``\\x1b[32m`` 改色、``\\r`` 回到行首覆盖——
  一条被阻止的动作可以把自己的"已放行"字样画到操作者眼前；
- **双向控制符**：``\\u202e``（RLO）等能让 ``report.pdf\\u202e..exe`` 这类路径
  "看起来是另一个路径"；
- **Markdown 语法**：事件报告里的链接 / 代码段可以被伪造，把操作者引向外部地址。

这里把它们转成可见转义或等义字符。**只影响展示**：审计日志与
``decision.to_dict()`` 保留原始字节——取证需要的是被管对象真正提交的内容。
"""

from __future__ import annotations

import json
import re
from typing import Any, Optional

# C0 控制符（含换行）、DEL、C1 控制符、Unicode 双向覆盖 / 隔离符
_UNSAFE_CHARS = r"\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069"
_SINGLE_LINE_RE = re.compile(f"[{_UNSAFE_CHARS}]")
# 多行文本保留换行（0x0A），其余与单行一致
_MULTILINE_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
# JSON：json.dumps 已转义字符串内的 C0 控制符，缩进产生的换行要保留，只需补 DEL / C1 / 双向符
_JSON_RE = re.compile(r"[\x7f-\x9f\u202a-\u202e\u2066-\u2069]")
# Markdown 正文位会改变渲染的字符
_MARKDOWN_RE = re.compile(r"([\\`*_\[\]<>|])")


def _escape(match: re.Match[str]) -> str:
    return match.group(0).encode("unicode_escape").decode("ascii")


def safe_text(value: Any) -> str:
    """单行展示：控制符与双向符转成可见转义（换行折叠为 ``\\\\n`` 字面量）。"""
    text = value if isinstance(value, str) else str(value)
    return _SINGLE_LINE_RE.sub(_escape, text)


def safe_block(value: Any) -> str:
    """多行展示：保留换行，其余控制符与双向符转成可见转义。"""
    text = value if isinstance(value, str) else str(value)
    return _MULTILINE_RE.sub(_escape, text)


def safe_json(data: Any, *, indent: Optional[int] = None) -> str:
    """序列化为 JSON，并把 DEL / C1 / 双向符写成 ``\\\\uXXXX`` 转义。

    对机器等价（解析结果相同），对人安全：直接 tail 输出时不会被改写显示。
    """
    text = json.dumps(data, ensure_ascii=False, indent=indent)
    return _JSON_RE.sub(lambda match: "\\u%04x" % ord(match.group(0)), text)


def safe_markdown(value: Any) -> str:
    """Markdown 正文位（列表项、表格单元）：净化后转义会改变渲染的字符。"""
    return _MARKDOWN_RE.sub(r"\\\1", safe_text(value))


def safe_code(value: Any) -> str:
    """Markdown 行内代码：反引号换成形近字符，防止被管对象提前闭合代码段。"""
    return "`" + safe_text(value).replace("`", "\u02cb") + "`"


__all__ = ["safe_text", "safe_block", "safe_json", "safe_markdown", "safe_code"]
