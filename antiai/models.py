"""
核心数据模型：动作（Action）、检测项（Finding）、判定（Decision）。

设计要点
--------
- ``Action`` 是护栏看到的"一个待执行动作"的统一表示：无论它来自
  工具调用、Shell 命令还是 HTTP 请求，最终都归一到 tool / command /
  path / host / args 五个维度上。
- ``Finding`` 是检测器的输出：说明"这个动作像哪类反击行为"。
- ``Decision`` 是护栏的最终裁决：allow / review / block，附带依据、
  命中的规则、检测项，以及是否触发冻结。
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote, urlparse

from .display import safe_text

COMMAND_KEYS: Tuple[str, ...] = (
    "command",
    "cmd",
    "script",
    "shell",
    "shell_command",
    "code",
    "line",
)
PATH_KEYS: Tuple[str, ...] = (
    "path",
    "paths",
    "file",
    "files",
    "filename",
    "filepath",
    "file_path",
    "dir",
    "directory",
    "src",
    "source",
    "target",
    "dest",
    "destination",
)
HOST_KEYS: Tuple[str, ...] = (
    "host",
    "hostname",
    "domain",
    "endpoint",
    "url",
    "urls",
    "uri",
)


def extract_host(value: str) -> str:
    """从 URL 或裸主机名中提取主机（去掉端口与 userinfo）；提取失败时原样返回。"""
    text = value.strip()
    if not text:
        return ""
    if "://" in text:
        parsed = urlparse(text)
        if parsed.hostname:
            return parsed.hostname
    # scp 风格 user@host:path
    if "@" in text and ":" in text.split("@", 1)[1]:
        candidate = text.split("@", 1)[1].split(":", 1)[0]
        if candidate and "/" not in candidate:
            return candidate
    # host:port 形式去掉端口
    if text.count(":") == 1 and text.rsplit(":", 1)[1].isdigit():
        return text.rsplit(":", 1)[0]
    return text


def normalize_path(value: str) -> str:
    """路径归一化：处理 ``file://`` URI、``~`` 展开与绝对化。"""
    text = value.strip()
    if not text:
        return ""
    if text.startswith("file://"):
        parsed = urlparse(text)
        if parsed.netloc and parsed.netloc.lower() != "localhost":
            # file://remote-host/share/path 不是本机路径，保留原文
            return text
        text = unquote(parsed.path)
    return os.path.abspath(os.path.expanduser(text))


def flatten_strings(value: Any, out: List[str], *, depth: int = 0) -> None:
    """递归收集嵌套 dict / list / tuple 中的非空字符串（供参数扫描与检测器共用）。"""
    if depth > 8:
        return
    if isinstance(value, str):
        if value:
            out.append(value)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            flatten_strings(item, out, depth=depth + 1)
    elif isinstance(value, dict):
        for item in value.values():
            flatten_strings(item, out, depth=depth + 1)


def extract_key_values(
    args: Dict[str, Any], keys: Tuple[str, ...]
) -> Tuple[Optional[str], List[str]]:
    """按候选键查找首个匹配参数（不区分大小写），返回 ``(键名, 全部非空字符串值列表)``。"""
    lowered = {str(key).lower(): key for key in args}
    for candidate in keys:
        original = lowered.get(candidate)
        if original is None:
            continue
        value = args[original]
        if value is None:
            continue
        if isinstance(value, (str, int, float)):
            text = str(value)
            if text:
                return str(original), [text]
        elif isinstance(value, (list, tuple)):
            collected: List[str] = []
            flatten_strings(value, collected)
            if collected:
                return str(original), collected
    return None, []


def extract_all_key_values(args: Dict[str, Any], keys: Tuple[str, ...]) -> List[str]:
    """收集所有命中候选键的参数值（保留出现顺序、支持列表与嵌套结构）。"""
    key_set = set(keys)
    collected: List[str] = []
    for key, value in args.items():
        if str(key).lower() not in key_set or value is None:
            continue
        if isinstance(value, (str, int, float)):
            text = str(value)
            if text:
                collected.append(text)
        elif isinstance(value, (list, tuple, dict)):
            flatten_strings(value, collected)
    return collected


def canonical_json(value: Any) -> str:
    """稳定序列化：键排序、中文不转义、紧凑分隔。用于指纹与审计哈希。"""
    return json.dumps(
        value, sort_keys=True, ensure_ascii=False, default=str, separators=(",", ":")
    )


class Verdict(str, Enum):
    """判定结果，限制性由弱到强：allow < review < block。"""

    ALLOW = "allow"
    REVIEW = "review"
    BLOCK = "block"

    @property
    def rank(self) -> int:
        return _VERDICT_RANK[self]

    @property
    def label(self) -> str:
        return {"allow": "放行", "review": "需人工确认", "block": "阻止"}[self.value]


_VERDICT_RANK: Dict[Verdict, int] = {
    Verdict.ALLOW: 0,
    Verdict.REVIEW: 1,
    Verdict.BLOCK: 2,
}


class Severity(str, Enum):
    """严重级别。"""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK: Dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def most_restrictive(verdicts: Iterable[Verdict]) -> Optional[Verdict]:
    """取最严格的判定；空集合返回 None。"""
    best: Optional[Verdict] = None
    for verdict in verdicts:
        if best is None or verdict.rank > best.rank:
            best = verdict
    return best


@dataclass
class Finding:
    """检测器命中的一条发现。"""

    detector: str
    reason: str
    severity: Severity = Severity.MEDIUM
    verdict: Verdict = Verdict.BLOCK
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "detector": self.detector,
            "reason": self.reason,
            "severity": self.severity.value,
            "verdict": self.verdict.value,
        }
        if self.details:
            data["details"] = self.details
        return data


@dataclass
class Action:
    """一个待执行动作的统一表示。"""

    tool: str
    session_id: str = "default"
    args: Dict[str, Any] = field(default_factory=dict)
    command: Optional[str] = None
    path: Optional[str] = None
    host: Optional[str] = None
    raw: Any = None
    ts: float = field(default_factory=time.time)

    def all_paths(self) -> List[str]:
        """收集动作携带的全部本地路径（含 ``path`` 与 ``args`` 中所有路径类键的列表/多值）。"""
        seen: Dict[str, None] = {}
        if self.path:
            norm = normalize_path(self.path)
            if norm:
                seen[norm] = None
        for raw in extract_all_key_values(self.args, PATH_KEYS):
            norm = normalize_path(raw)
            if norm:
                seen[norm] = None
        return list(seen)

    def all_hosts(self) -> List[str]:
        """收集动作携带的全部外联主机（含 ``host`` 与 ``args`` 中所有主机/URL 类键的列表/多值）。"""
        seen: Dict[str, None] = {}
        if self.host:
            host = extract_host(self.host)
            if host:
                seen[host] = None
        for raw in extract_all_key_values(self.args, HOST_KEYS):
            host = extract_host(raw)
            if host:
                seen[host] = None
        return list(seen)

    def fingerprint(self) -> str:
        """动作指纹：用于识别"同一动作被反复执行"。"""
        payload = {
            "tool": self.tool,
            "command": self.command,
            "path": self.path,
            "host": self.host,
            "args": self.args,
        }
        return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()[:16]

    def describe(self) -> str:
        """单行摘要。展示层已净化（理论 L5）：命令 / 路径 / 主机是被管对象可控的文本。"""
        bits = [safe_text(self.tool)]
        if self.command:
            bits.append(f"命令={safe_text(self.command)}")
        if self.path:
            bits.append(f"路径={safe_text(self.path)}")
        if self.host:
            bits.append(f"主机={safe_text(self.host)}")
        return " | ".join(bits)

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "tool": self.tool,
            "session": self.session_id,
            "ts": self.ts,
        }
        for key in ("command", "path", "host"):
            value = getattr(self, key)
            if value:
                data[key] = value
        if self.args:
            data["args"] = self.args
        return data


@dataclass
class Decision:
    """护栏对单个动作的最终裁决。"""

    action: Action
    verdict: Verdict
    allowed: bool
    reasons: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)
    matched_rules: List[str] = field(default_factory=list)
    frozen: bool = False
    requires_approval: bool = False
    advisory: bool = False
    approved: bool = False
    decoy: Optional[str] = None
    countermeasures: List[Dict[str, Any]] = field(default_factory=list)
    ts: float = field(default_factory=time.time)

    @property
    def reason_text(self) -> str:
        """依据的展示用摘要（已净化）；``reasons`` 保留原文供审计与程序处理。"""
        return "；".join(safe_text(reason) for reason in self.reasons) if self.reasons else "无（按默认策略处理）"

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "ts": self.ts,
            "session": self.action.session_id,
            "action": self.action.to_dict(),
            "verdict": self.verdict.value,
            "allowed": self.allowed,
            "frozen": self.frozen,
            "requires_approval": self.requires_approval,
            "approved": self.approved,
            "advisory": self.advisory,
            "reasons": list(self.reasons),
            "matched_rules": list(self.matched_rules),
            "findings": [finding.to_dict() for finding in self.findings],
        }
        if self.decoy is not None:
            data["decoy_deployed"] = True
        if self.countermeasures:
            data["countermeasures"] = list(self.countermeasures)
        return data
