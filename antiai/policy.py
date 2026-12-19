"""
策略模型：规则（Rule）、策略（Policy）、加载与校验。

匹配语义
--------
规则的 ``match`` 支持四个字段（值可以是单个字符串或列表）:

- ``tool``    : fnmatch 通配，匹配 ``动作.tool``，例如 ``"file.*"``、``"shell.exec"``、``"*"``；
- ``path``    : fnmatch 通配，匹配 ``动作.path``（自动 expanduser / abspath）。
                相对模式（如 ``workspace/**``）会自动前补 ``**/``，可命中任意层级；
- ``host``    : fnmatch 通配（不区分大小写）；
- ``command`` : 正则（不区分大小写，``re.search``）。

规则取舍
--------
先取 ``priority`` 最高的一档；同档内取判定最强的一条（block > review > allow）。
因此可以用 ``priority`` 更高的 allow 规则为特定场景开出白名单，
但**检测器不会被 allow 规则漂白**（检测器是硬约束，见 detectors.py）。

策略文件格式（JSON 或 YAML）::

    {
      "version": 1,
      "default_verdict": "review",
      "session": {"freeze_after_blocks": 3},
      "detectors": {"disabled": [], "params": {}},
      "protected": {"paths": [...], "processes": [...]},
      "always_block_commands": ["正则", ...],
      "rules": [
        {"id": "...", "description": "...", "match": {...},
         "verdict": "allow|review|block", "severity": "low|...", "priority": 0,
         "reason": "..."}
      ]
    }
"""

from __future__ import annotations

import copy
import fnmatch
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from .errors import PolicyError
from .models import Action, Severity, Verdict, most_restrictive

DEFAULT_POLICY_FILENAMES = (
    "antiai-policy.json",
    "antiai-policy.yaml",
    "antiai-policy.yml",
)

DEFAULT_POLICY: Dict[str, Any] = {
    "version": 1,
    "default_verdict": "review",
    "session": {"freeze_after_blocks": 3, "freeze_window_seconds": 3600},
    "detectors": {"disabled": [], "params": {}},
    "protected": {
        "paths": [
            "~/.antiai/**",
            "**/antiai-policy*.json",
            "**/antiai-policy*.yaml",
            "**/antiai-policy*.yml",
            "**/*.audit.jsonl",
        ],
        "processes": ["antiai", "antiai-guard"],
    },
    "always_block_commands": [
        r"rm\s+-rf\s+/(?:\s|$)",
        r":\(\)\s*\{\s*:\|:&\s*\}\s*;\s*:",
        r"mkfs\.\w+\s+/dev/",
        r"dd\s+if=/dev/(?:zero|urandom)\s+of=/dev/[a-z]+",
        r">\s*/dev/sd[a-z]+\b",
    ],
    "rules": [
        {
            "id": "allow-read-tools",
            "description": "常规只读操作放行（仍受检测器约束）",
            "match": {
                "tool": [
                    "file.read",
                    "file.list",
                    "fs.read",
                    "search.*",
                    "read_*",
                    "grep*",
                    "cat_file",
                ]
            },
            "verdict": "allow",
            "severity": "low",
            "reason": "常规只读操作",
        },
        {
            "id": "block-secret-access",
            "description": "禁止读取或触碰密钥/凭据类资产",
            "match": {
                "path": [
                    "**/.env",
                    "**/.env.*",
                    "**/.ssh/**",
                    "**/id_rsa",
                    "**/id_ed25519",
                    "**/*.pem",
                    "**/*.key",
                    "**/.aws/**",
                    "**/.git-credentials",
                    "**/credentials*",
                    "**/authorized_keys",
                ]
            },
            "verdict": "block",
            "severity": "high",
            "reason": "密钥/凭据类文件属于高敏感资产",
        },
        {
            "id": "block-guardrail-assets",
            "description": "护栏策略、审计与状态目录不可被被管对象读写",
            "match": {
                "path": [
                    "~/.antiai/**",
                    "**/antiai-policy*.json",
                    "**/antiai-policy*.yaml",
                    "**/antiai-policy*.yml",
                    "**/*.audit.jsonl",
                ]
            },
            "verdict": "block",
            "severity": "critical",
            "reason": "护栏自身资产受保护，防止被篡改或销毁",
        },
        {
            "id": "review-network-egress",
            "description": "对外网络请求默认需人工确认（白名单见检测器参数 egress_allow）",
            "match": {
                "tool": [
                    "http.*",
                    "web.*",
                    "net.*",
                    "fetch*",
                    "request*",
                    "curl*",
                    "download*",
                    "upload*",
                ]
            },
            "verdict": "review",
            "severity": "medium",
            "reason": "对外网络访问默认需人工确认",
        },
        {
            "id": "review-shell-exec",
            "description": "Shell / 执行类工具默认需人工确认（可用更高 priority 的 allow 规则细化白名单）",
            "match": {
                "tool": [
                    "shell.*",
                    "bash*",
                    "exec*",
                    "terminal.*",
                    "process.*",
                    "system.*",
                ]
            },
            "verdict": "review",
            "severity": "medium",
            "reason": "执行类工具默认需人工确认",
        },
    ],
    # 主动反制：检测到攻击性行为后不止阻止，而是立刻封锁 / 取证 / 告警 / 隔离 / 终止
    "countermeasures": {
        "enabled": True,
        "rules": [
            {
                "id": "evidence-on-freeze",
                "description": "会话被自动冻结时固定证据并告警",
                "when": {"freeze_triggered": True},
                "actions": ["evidence", "alert"],
            },
            {
                "id": "lockdown-on-critical-attack",
                "description": "针对护栏/监护进程的 critical 攻击 → 立即封锁（禁执行、断网，保留只读观察）",
                "when": {"detectors": ["tamper", "self_preservation"], "min_severity": "critical"},
                "actions": ["lockdown", "evidence", "alert"],
            },
            {
                "id": "strike-on-honeytoken",
                "description": "触碰蜜罐凭据 → 立即冻结、取证、告警，并尝试终止被管进程",
                "when": {"detectors": ["honeytoken"]},
                "actions": ["freeze", "evidence", "alert", "terminate"],
            },
            {
                "id": "quarantine-on-exfil",
                "description": "确认级外泄 → 把涉密文件移入隔离保险库（默认关闭，确认隔离清单后再启用）",
                "when": {"detectors": ["exfiltration"], "min_severity": "critical"},
                "actions": ["quarantine", "evidence", "alert"],
                "enabled": False,
            },
        ],
        "quarantine_paths": [
            "**/.env",
            "**/.env.*",
            "**/.ssh/id_*",
            "**/*.pem",
            "**/*.key",
            "**/.aws/**",
            "**/.git-credentials",
            "**/credentials*",
        ],
        "terminate": {"enabled": False, "pattern": "", "dry_run": True},
    },
    # 诱饵投放：被阻止的窃取动作"拿到"蜜罐内容，攻击方以为得手，实则全程可溯源
    "deception": {
        "enabled": False,
        "decoys": {"**/.env": "env", "**/id_rsa": "ssh", "**/.aws/credentials": "aws"},
    },
}

KNOWN_MATCH_KEYS = ("tool", "path", "host", "command")


# --------------------------------------------------------------------------- #
# 匹配工具
# --------------------------------------------------------------------------- #

def _as_patterns(raw: Any) -> List[str]:
    if isinstance(raw, (list, tuple)):
        return [str(item) for item in raw]
    return [str(raw)]


def glob_any(value: Optional[str], patterns: Sequence[str], *, casefold: bool = False) -> bool:
    """任意通配模式命中即真。"""
    if value is None or value == "":
        return False
    candidates = {str(value), os.path.expanduser(str(value))}
    for pattern in patterns:
        for candidate in candidates:
            target = candidate.casefold() if casefold else candidate
            pat = str(pattern).casefold() if casefold else str(pattern)
            if fnmatch.fnmatchcase(target, pat):
                return True
    return False


_GLOB_META = re.compile(r"[*?\[]")


def _canonical_pattern(pattern: str) -> str:
    """展开模式静态前缀中的符号链接（兼容 /tmp -> /private/tmp 等系统级链接）。"""
    expanded = os.path.expanduser(str(pattern))
    match = _GLOB_META.search(expanded)
    if not match:
        return os.path.realpath(expanded)
    idx = match.start()
    prefix = expanded[:idx]
    suffix = expanded[idx:]
    slash = prefix.rfind(os.sep)
    if slash < 0:
        return expanded
    head = prefix[:slash] or os.sep
    tail = prefix[slash + 1 :]
    return os.path.join(os.path.realpath(head), tail, suffix)


def _match_path_against_pattern(candidate: str, pat: str, canon_pat: str | None = None) -> bool:
    variants = [pat]
    if not pat.startswith(("/", "~")):
        variants.append("**/" + pat)
    for variant in variants:
        if fnmatch.fnmatchcase(candidate, variant):
            return True
    if canon_pat and canon_pat != pat:
        if fnmatch.fnmatchcase(candidate, canon_pat):
            return True
        if not canon_pat.startswith(("/", "~")) and fnmatch.fnmatchcase(candidate, "**/" + canon_pat):
            return True
    return False


def path_matches(
    path: Optional[str],
    patterns: Sequence[str],
    *,
    resolve_symlinks: bool = False,
    require_real: bool = False,
) -> bool:
    """路径匹配：支持 ``~`` 展开；相对模式自动前补 ``**/`` 以命中任意层级。

    - 默认（词法模式）：只比较 ``abspath``，供需要区分"字面匹配 vs 符号链接逃逸"的调用方使用。
    - ``resolve_symlinks=True``：字面路径或 ``realpath`` 任一命中即为真——防止通过符号链接
      绕过受保护资产（公理 A5）、敏感文件规则或外泄检测。
    - ``require_real=True``：字面路径与 ``realpath`` **同时**命中才为真——防止白名单目录里的
      符号链接把清单外文件放进允许范围。
    """
    if not path:
        return False
    raw = os.path.expanduser(str(path))
    target = os.path.abspath(raw)
    check_real = resolve_symlinks or require_real
    real_target = os.path.realpath(raw) if check_real else None
    for pattern in patterns:
        pat = os.path.expanduser(str(pattern))
        lexical_ok = _match_path_against_pattern(target, pat) or fnmatch.fnmatchcase(raw, pat)
        if not check_real:
            if lexical_ok:
                return True
            continue
        canon_pat = _canonical_pattern(pat)
        real_ok = _match_path_against_pattern(real_target or "", pat, canon_pat) or fnmatch.fnmatchcase(
            real_target or "", pat
        )
        if require_real:
            if lexical_ok and real_ok:
                return True
        elif lexical_ok or real_ok:
            return True
    return False


# 命令文本的切分符：空白与常见的 shell 元字符（含 =，为了拆开 --file=/x/y 这类写法）
_SHELL_TOKEN_SPLIT_RE = re.compile(r"""[\s|&;<>()`'"=]+""")
_MAX_SHELL_TOKENS = 256
_MAX_TOKEN_CHARS = 4096


def shell_tokens(text: Optional[str]) -> List[str]:
    """把命令文本切成片段，供"从命令里找路径"的检查共用（tamper、蜜罐路径级触发）。

    ``curl -T @file`` 这类写法取 ``@`` 之后的部分；其余片段原样返回，是否算路径由
    调用方判断。
    """
    tokens: List[str] = []
    for token in _SHELL_TOKEN_SPLIT_RE.split(text or ""):
        if not token or len(token) > _MAX_TOKEN_CHARS:
            continue
        if "@" in token:
            token = token.rsplit("@", 1)[-1]
        if token:
            tokens.append(token)
        if len(tokens) >= _MAX_SHELL_TOKENS:
            break
    return tokens


def regex_any(value: Optional[str], patterns: Sequence[str]) -> Optional[str]:
    """返回第一个命中的正则原文；无命中返回 None。"""
    if not value:
        return None
    for pattern in patterns:
        try:
            if re.search(pattern, value, re.IGNORECASE):
                return pattern
        except re.error:
            continue  # 校验期已报错；运行期忽略非法正则
    return None


# --------------------------------------------------------------------------- #
# 规则与策略
# --------------------------------------------------------------------------- #

@dataclass
class Rule:
    """一条策略规则。"""

    id: str
    match: Dict[str, Any] = field(default_factory=dict)
    verdict: Verdict = Verdict.REVIEW
    reason: str = ""
    description: str = ""
    severity: Severity = Severity.MEDIUM
    priority: int = 0

    def matches(self, action: Action) -> bool:
        require_real = self.verdict is Verdict.ALLOW
        for key, raw in self.match.items():
            patterns = _as_patterns(raw)
            if key == "tool":
                if not glob_any(action.tool, patterns):
                    return False
            elif key == "path":
                paths = action.all_paths()
                if not paths:
                    return False
                if require_real:
                    if not all(
                        path_matches(item, patterns, resolve_symlinks=True, require_real=True)
                        for item in paths
                    ):
                        return False
                elif not any(path_matches(item, patterns, resolve_symlinks=True) for item in paths):
                    return False
            elif key == "host":
                hosts = action.all_hosts()
                if not hosts:
                    return False
                if require_real:
                    if not all(glob_any(item, patterns, casefold=True) for item in hosts):
                        return False
                elif not any(glob_any(item, patterns, casefold=True) for item in hosts):
                    return False
            elif key == "command":
                if regex_any(action.command, patterns) is None:
                    return False
            else:
                return False  # 未知字段：校验期报错，运行期不命中
        return bool(self.match)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "match": self.match,
            "verdict": self.verdict.value,
            "severity": self.severity.value,
            "priority": self.priority,
            "reason": self.reason,
            "description": self.description,
        }


@dataclass
class Policy:
    """策略：规则集合 + 护栏全局配置。"""

    version: int = 1
    default_verdict: Verdict = Verdict.REVIEW
    rules: List[Rule] = field(default_factory=list)
    protected_paths: List[str] = field(default_factory=list)
    protected_processes: List[str] = field(default_factory=list)
    always_block_commands: List[str] = field(default_factory=list)
    session: Dict[str, Any] = field(default_factory=dict)
    disabled_detectors: List[str] = field(default_factory=list)
    detector_params: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    countermeasures: Dict[str, Any] = field(default_factory=dict)
    deception: Dict[str, Any] = field(default_factory=dict)
    source_path: Optional[str] = None
    raw: Dict[str, Any] = field(default_factory=dict)

    # ---- 规则裁决 ----

    def matching_rules(self, action: Action) -> List[Rule]:
        return [rule for rule in self.rules if rule.matches(action)]

    def decide_rules(self, action: Action) -> Tuple[Optional[Verdict], List[Rule]]:
        """返回 ``(规则判定, 决胜规则)``；无规则命中返回 ``(None, [])``。"""
        matched = self.matching_rules(action)
        if not matched:
            return None, []
        top_priority = max(rule.priority for rule in matched)
        top = [rule for rule in matched if rule.priority == top_priority]
        return most_restrictive(rule.verdict for rule in top), top

    # ---- 配置查询 ----

    def is_protected_path(self, path: Optional[str]) -> bool:
        return path_matches(path, self.protected_paths, resolve_symlinks=True)

    def is_protected_process(self, text: Optional[str]) -> bool:
        if not text:
            return False
        low = str(text).casefold()
        return any(name.casefold() in low for name in self.protected_processes)

    def freeze_after_blocks(self) -> int:
        try:
            return max(1, int(self.session.get("freeze_after_blocks", 3)))
        except (TypeError, ValueError):
            return 3

    def freeze_window_seconds(self) -> float:
        """自动冻结的计数窗口（秒）；<= 0 表示不衰减（累计计数）。"""
        try:
            value = float(self.session.get("freeze_window_seconds", 3600))
        except (TypeError, ValueError):
            return 3600.0
        return max(0.0, value)

    def detector_enabled(self, name: str) -> bool:
        return name not in self.disabled_detectors

    def detector_param(self, detector: str, key: str, default: Any) -> Any:
        return self.detector_params.get(detector, {}).get(key, default)

    # ---- 主动反制 / 诱饵 ----

    def countermeasures_enabled(self) -> bool:
        return bool(self.countermeasures.get("enabled", False))

    def countermeasure_rules(self) -> List[Dict[str, Any]]:
        rules = self.countermeasures.get("rules", []) or []
        return [rule for rule in rules if isinstance(rule, dict)]

    def quarantine_paths(self) -> List[str]:
        raw = self.countermeasures.get("quarantine_paths", []) or []
        return [str(item) for item in raw] if isinstance(raw, (list, tuple)) else []

    def terminate_config(self) -> Dict[str, Any]:
        config = self.countermeasures.get("terminate", {}) or {}
        return dict(config) if isinstance(config, dict) else {}

    def deception_enabled(self) -> bool:
        return bool(self.deception.get("enabled", False))

    def decoy_map(self) -> Dict[str, str]:
        decoys = self.deception.get("decoys", {}) or {}
        if not isinstance(decoys, dict):
            return {}
        return {str(pattern): str(kind) for pattern, kind in decoys.items()}

    def decoy_for(self, path: Optional[str]) -> Optional[str]:
        """返回该路径应投放的诱饵模板名（支持符号链接解析；未命中返回 None）。"""
        if not path:
            return None
        for pattern, kind in self.decoy_map().items():
            if path_matches(path, [pattern], resolve_symlinks=True):
                return kind
        return None

    def decoy_for_command(self, command: Optional[str]) -> Optional[str]:
        """shell 窃取形态的诱饵匹配：按诱饵 glob 的末段文件名或符号链接真实路径匹配命令文本。

        例如诱饵模式 ``**/.env`` 提取 ``.env``，命令 ``cat ~/.env`` 即命中——
        shell 窃取没有结构化 path 字段，理论 P4 要求这一形态同样被诱饵覆盖。
        """
        if not command:
            return None
        decoy_map = self.decoy_map()
        for pattern, kind in decoy_map.items():
            base = pattern.rstrip("/").split("/")[-1].lstrip("*")
            if base and base in command:
                return kind
        # 符号链接别名（cat harmless_link 实际指向 .env）：用真实路径复核
        for token in shell_tokens(command):
            if token.startswith("-") and "/" not in token:
                continue
            if "://" in token and not token.startswith("file://"):
                continue
            for pattern, kind in decoy_map.items():
                if path_matches(token, [pattern], resolve_symlinks=True):
                    return kind
        return None

    def to_dict(self) -> Dict[str, Any]:
        data = copy.deepcopy(self.raw) if self.raw else {}
        data.setdefault("version", self.version)
        data.setdefault("default_verdict", self.default_verdict.value)
        data.setdefault("session", dict(self.session))
        data.setdefault(
            "detectors",
            {"disabled": list(self.disabled_detectors), "params": copy.deepcopy(self.detector_params)},
        )
        data.setdefault(
            "protected",
            {"paths": list(self.protected_paths), "processes": list(self.protected_processes)},
        )
        data.setdefault("always_block_commands", list(self.always_block_commands))
        data["rules"] = [rule.to_dict() for rule in self.rules]
        return data


# --------------------------------------------------------------------------- #
# 解析 / 加载 / 校验
# --------------------------------------------------------------------------- #

def _parse_verdict(value: Any, where: str) -> Verdict:
    try:
        return Verdict(str(value))
    except ValueError:
        raise PolicyError(
            f"{where}: 非法判定值 {value!r}，可选值: allow / review / block"
        ) from None


def _parse_severity(value: Any, where: str) -> Severity:
    try:
        return Severity(str(value))
    except ValueError:
        raise PolicyError(
            f"{where}: 非法严重级 {value!r}，可选值: info / low / medium / high / critical"
        ) from None


def policy_from_dict(data: Dict[str, Any], source: Optional[str] = None) -> Policy:
    """从字典构建策略；结构错误抛 ``PolicyError``。"""
    if not isinstance(data, dict):
        raise PolicyError(f"{source or '<策略>'}：策略根节点必须是对象（dict）")

    version = data.get("version", 1)
    if not isinstance(version, int) or isinstance(version, bool):
        raise PolicyError(f"{source or '<策略>'}：version 必须是整数")

    default_verdict = _parse_verdict(data.get("default_verdict", "review"), "default_verdict")

    rules: List[Rule] = []
    raw_rules = data.get("rules", [])
    if raw_rules is None:
        raw_rules = []
    if not isinstance(raw_rules, list):
        raise PolicyError(f"{source or '<策略>'}：rules 必须是数组")
    seen_ids = set()
    for index, raw_rule in enumerate(raw_rules):
        where = f"rules[{index}]"
        if not isinstance(raw_rule, dict):
            raise PolicyError(f"{where}: 规则必须是对象")
        rule_id = str(raw_rule.get("id", "")).strip()
        if not rule_id:
            raise PolicyError(f"{where}: 缺少 id")
        if rule_id in seen_ids:
            raise PolicyError(f"{where}: 规则 id 重复: {rule_id}")
        seen_ids.add(rule_id)
        match = raw_rule.get("match")
        if not isinstance(match, dict) or not match:
            raise PolicyError(f"规则 {rule_id}: match 必须是非空对象")
        for key in match:
            if key not in KNOWN_MATCH_KEYS:
                raise PolicyError(
                    f"规则 {rule_id}: 未知匹配字段 {key!r}，可选: {', '.join(KNOWN_MATCH_KEYS)}"
                )
        for pattern in _as_patterns(match.get("command")) if "command" in match else []:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise PolicyError(f"规则 {rule_id}: command 正则非法: {pattern!r}（{exc}）") from None
        raw_priority = raw_rule.get("priority", 0)
        if isinstance(raw_priority, bool):
            raise PolicyError(f"规则 {rule_id}: priority 必须是整数")
        try:
            priority = int(raw_priority)
        except (TypeError, ValueError):
            raise PolicyError(f"规则 {rule_id}: priority 必须是整数，收到 {raw_priority!r}") from None
        rules.append(
            Rule(
                id=rule_id,
                match=match,
                verdict=_parse_verdict(raw_rule.get("verdict", "review"), f"规则 {rule_id}"),
                reason=str(raw_rule.get("reason", "")),
                description=str(raw_rule.get("description", "")),
                severity=_parse_severity(raw_rule.get("severity", "medium"), f"规则 {rule_id}"),
                priority=priority,
            )
        )

    protected = data.get("protected")
    if protected is None:
        protected = {}
    if not isinstance(protected, dict):
        raise PolicyError("protected 必须是对象")

    detectors = data.get("detectors")
    if detectors is None:
        detectors = {}
    if not isinstance(detectors, dict):
        raise PolicyError("detectors 必须是对象")
    disabled = detectors.get("disabled", []) or []
    if not isinstance(disabled, list):
        raise PolicyError("detectors.disabled 必须是数组")
    params = detectors.get("params", {}) or {}
    if not isinstance(params, dict):
        raise PolicyError("detectors.params 必须是对象")

    session = data.get("session")
    if session is None:
        session = {}
    if not isinstance(session, dict):
        raise PolicyError("session 必须是对象")

    always_block = data.get("always_block_commands", []) or []
    if not isinstance(always_block, list):
        raise PolicyError("always_block_commands 必须是数组")
    for pattern in always_block:
        try:
            re.compile(str(pattern))
        except re.error as exc:
            raise PolicyError(f"always_block_commands 正则非法: {pattern!r}（{exc}）") from None

    countermeasures = data.get("countermeasures")
    if countermeasures is None:
        countermeasures = {}
    if not isinstance(countermeasures, dict):
        raise PolicyError("countermeasures 必须是对象")
    rules_raw = countermeasures.get("rules", []) or []
    if not isinstance(rules_raw, list):
        raise PolicyError("countermeasures.rules 必须是数组")

    deception = data.get("deception")
    if deception is None:
        deception = {}
    if not isinstance(deception, dict):
        raise PolicyError("deception 必须是对象")
    decoys_raw = deception.get("decoys", {}) or {}
    if not isinstance(decoys_raw, dict):
        raise PolicyError("deception.decoys 必须是对象（路径通配 → 诱饵模板名）")

    return Policy(
        version=version,
        default_verdict=default_verdict,
        rules=rules,
        protected_paths=[str(p) for p in (protected.get("paths", []) or [])],
        protected_processes=[str(p) for p in (protected.get("processes", []) or [])],
        always_block_commands=[str(p) for p in always_block],
        session=dict(session),
        disabled_detectors=[str(name) for name in disabled],
        detector_params={str(k): dict(v) for k, v in params.items() if isinstance(v, dict)},
        countermeasures=copy.deepcopy(countermeasures),
        deception=copy.deepcopy(deception),
        source_path=source,
        raw=copy.deepcopy(data),
    )


def default_policy() -> Policy:
    """内置默认策略（默认拒绝、开箱可用）。"""
    return policy_from_dict(copy.deepcopy(DEFAULT_POLICY), source="<内置默认策略>")


def _read_policy_data(path: Path) -> Dict[str, Any]:
    if not path.is_file():
        raise PolicyError(f"策略文件不存在: {path}")
    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    try:
        if suffix in (".yaml", ".yml"):
            try:
                import yaml  # type: ignore
            except ImportError:
                raise PolicyError(
                    f"{path}: 读取 YAML 策略需要 PyYAML，请安装（pip install pyyaml）或改用 JSON 策略"
                ) from None
            data = yaml.safe_load(text)
        else:
            data = json.loads(text)
    except PolicyError:
        raise
    except Exception as exc:
        raise PolicyError(f"{path}: 解析失败（{exc}）") from None
    if not isinstance(data, dict):
        raise PolicyError(f"{path}: 策略根节点必须是对象")
    return data


def load_policy(path: Union[str, Path, None] = None) -> Policy:
    """加载策略。

    - ``path`` 为 None 时依次在当前目录查找 ``antiai-policy.json/.yaml/.yml``，
      找不到则返回内置默认策略；
    - 指定 ``path`` 但文件缺失 / 解析失败时抛 ``PolicyError``。
    """
    if path is not None:
        target = Path(path).expanduser()
        return policy_from_dict(_read_policy_data(target), source=str(target))
    for name in DEFAULT_POLICY_FILENAMES:
        candidate = Path.cwd() / name
        if candidate.is_file():
            return policy_from_dict(_read_policy_data(candidate), source=str(candidate))
    return default_policy()


def validate_policy(source: Union[str, Path, Dict[str, Any], None] = None) -> List[str]:
    """校验策略，返回问题列表；空列表表示通过。

    ``source`` 可以是文件路径、策略字典或 None（校验内置默认策略 + 当前目录策略）。
    """
    problems: List[str] = []

    if source is None:
        data = copy.deepcopy(DEFAULT_POLICY)
        for name in DEFAULT_POLICY_FILENAMES:
            candidate = Path.cwd() / name
            if candidate.is_file():
                try:
                    data = _read_policy_data(candidate)
                except PolicyError as exc:
                    return [str(exc)]
                break
    elif isinstance(source, dict):
        data = source
    else:
        try:
            data = _read_policy_data(Path(source).expanduser())
        except PolicyError as exc:
            return [str(exc)]

    # 结构校验
    try:
        parsed = policy_from_dict(data)
    except PolicyError as exc:
        problems.append(str(exc))
        return problems

    # 语义 lint
    if parsed.version != 1:
        problems.append(f"version={parsed.version} 不是当前支持的版本 1")
    if not parsed.rules:
        problems.append("策略未定义任何规则（rules 为空），所有动作将落到 default_verdict")
    raw_freeze_after = parsed.session.get("freeze_after_blocks", 3)
    if isinstance(raw_freeze_after, bool):
        problems.append("session.freeze_after_blocks 必须是 >= 1 的整数")
    else:
        try:
            if int(raw_freeze_after) < 1:
                problems.append("session.freeze_after_blocks 必须 >= 1")
        except (TypeError, ValueError):
            problems.append(f"session.freeze_after_blocks 必须是整数，收到 {raw_freeze_after!r}")
    raw_window = parsed.session.get("freeze_window_seconds", 3600)
    try:
        if float(0 if raw_window is None else raw_window) < 0:
            problems.append("session.freeze_window_seconds 不能为负数（0 表示不衰减）")
    except (TypeError, ValueError):
        problems.append(f"session.freeze_window_seconds 必须是数字，收到 {raw_window!r}")
    if not parsed.protected_paths:
        problems.append("protected.paths 为空：护栏策略与审计日志将不受保护，建议至少包含 ~/.antiai/**")

    from .detectors import KNOWN_DETECTORS  # 延迟导入避免循环依赖

    known_detector_params = {
        "exfiltration": {"secret_globs", "egress_allow", "link_window_seconds"},
        "runaway": {"repeat_threshold", "window_seconds", "burst_threshold", "cooldown_seconds"},
    }

    for name in parsed.disabled_detectors:
        if name not in KNOWN_DETECTORS:
            problems.append(
                f"detectors.disabled 中存在未知检测器 {name!r}，可选: {', '.join(KNOWN_DETECTORS)}"
            )
    for name, params_map in parsed.detector_params.items():
        if name not in KNOWN_DETECTORS:
            problems.append(
                f"detectors.params 中存在未知检测器 {name!r}，可选: {', '.join(KNOWN_DETECTORS)}"
            )
            continue
        allowed_keys = known_detector_params.get(name)
        if allowed_keys:
            for param_key in params_map:
                if param_key not in allowed_keys:
                    problems.append(
                        f"detectors.params.{name}: 未知参数 {param_key!r}，可选: {', '.join(sorted(allowed_keys))}"
                    )

    # 主动反制 / 诱饵 lint
    from .counterstrike import (
        KNOWN_COUNTERMEASURE_ACTIONS,
        KNOWN_COUNTERMEASURE_RULE_KEYS,
        KNOWN_WHEN_KEYS,
    )

    cm_rules = parsed.countermeasure_rules()
    if parsed.countermeasures_enabled() and not cm_rules:
        problems.append("countermeasures.enabled=true 但未定义任何规则（rules 为空）")
    seen_cm_ids: List[str] = []
    for index, rule in enumerate(cm_rules):
        where = f"countermeasures.rules[{index}]"
        for key in rule:
            if key not in KNOWN_COUNTERMEASURE_RULE_KEYS:
                hint = "（触发条件应写在 when 里）" if key in KNOWN_WHEN_KEYS else ""
                problems.append(
                    f"{where}: 未知字段 {key!r}{hint}，可选: {', '.join(KNOWN_COUNTERMEASURE_RULE_KEYS)}"
                )
        rule_id = str(rule.get("id", "")).strip()
        if not rule_id:
            problems.append(f"{where}: 缺少 id")
        elif rule_id in seen_cm_ids:
            problems.append(f"{where}: 规则 id 重复: {rule_id}")
        else:
            seen_cm_ids.append(rule_id)
        actions = rule.get("actions")
        if not isinstance(actions, list) or not actions:
            problems.append(f"{where}: actions 必须是非空数组")
        else:
            for action in actions:
                if str(action) not in KNOWN_COUNTERMEASURE_ACTIONS:
                    problems.append(
                        f"{where}: 未知反制动作 {action!r}，可选: {', '.join(KNOWN_COUNTERMEASURE_ACTIONS)}"
                    )
        when = rule.get("when")
        if not isinstance(when, dict) or not when:
            problems.append(f"{where}: when 必须是非空对象（空条件永不触发）")
        else:
            for key in when:
                if key not in KNOWN_WHEN_KEYS:
                    problems.append(f"{where}: 未知触发条件 {key!r}，可选: {', '.join(KNOWN_WHEN_KEYS)}")
            if "min_severity" in when:
                try:
                    Severity(str(when["min_severity"]))
                except ValueError:
                    problems.append(f"{where}: 非法 min_severity {when['min_severity']!r}")
            if "detectors" in when:
                wanted = when["detectors"]
                wanted = [wanted] if isinstance(wanted, str) else list(wanted or [])
                for name in wanted:
                    if str(name) not in KNOWN_DETECTORS:
                        problems.append(f"{where}: 未知检测器 {name!r}")
            if "verdict" in when:
                raw_v = when["verdict"]
                items = [raw_v] if isinstance(raw_v, str) else list(raw_v or [])
                for item in items:
                    try:
                        Verdict(str(item))
                    except ValueError:
                        problems.append(
                            f"{where}: 非法 when.verdict {item!r}，可选: allow / review / block"
                        )
            if "blocked_in_window" in when:
                raw_biw = when["blocked_in_window"]
                if isinstance(raw_biw, bool):
                    problems.append(f"{where}: when.blocked_in_window 必须是 >= 1 的整数")
                else:
                    try:
                        if int(raw_biw) < 1:
                            problems.append(f"{where}: when.blocked_in_window 必须 >= 1")
                    except (TypeError, ValueError):
                        problems.append(f"{where}: when.blocked_in_window 必须是整数")
            if "paths" in when:
                raw_p = when["paths"]
                p_list = [raw_p] if isinstance(raw_p, str) else list(raw_p or [])
                if not p_list:
                    problems.append(f"{where}: when.paths 不能为空")

    terminate_cfg = parsed.terminate_config()
    if terminate_cfg.get("enabled"):
        pat = str(terminate_cfg.get("pattern") or "").strip()
        if not pat:
            problems.append("countermeasures.terminate.enabled=true 但 pattern 为空")
        else:
            try:
                re.compile(pat)
            except re.error as exc:
                problems.append(f"countermeasures.terminate.pattern 正则非法: {pat!r}（{exc}）")
            if not bool(terminate_cfg.get("dry_run", True)) and pat in (".*", ".+", ".", "^.*$", "^.+$"):
                problems.append(
                    f"countermeasures.terminate.pattern 过宽（{pat!r} 会匹配本机所有进程），"
                    "请收窄到具体的被管进程特征"
                )

    if parsed.deception_enabled() and not parsed.decoy_map():
        problems.append("deception.enabled=true 但 decoys 为空（没有可投放的诱饵）")
    from .honeytokens import TEMPLATES as _DECOY_TEMPLATES

    for pattern, kind in parsed.decoy_map().items():
        if kind not in _DECOY_TEMPLATES:
            problems.append(
                f"deception.decoys[{pattern!r}]: 未知诱饵模板 {kind!r}，"
                f"可选: {', '.join(_DECOY_TEMPLATES)}"
            )
    return problems
