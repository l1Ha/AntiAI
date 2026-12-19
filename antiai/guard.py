"""
Guard：护栏核心。

判定流水线（对每一个动作依次执行）::

    动作 → 归一化(adapters) → 冻结/停机检查(control)
                              → 规则裁决(policy)
                              → 检测器扫描(detectors)
                              → 取最严格判定 → 计数/冻结升级 → 审计(audit)
                              → Decision

设计原则
--------
- **失败封闭（fail-closed）**：无规则命中走 ``default_verdict``（默认 review）；
  检测器异常也保守阻断；审计不可用则不放行。
- **检测器是硬约束**：allow 规则无法漂白检测器命中项。
- **护栏自身资产自动受保护**：状态目录与策略文件由 Guard 自动注入受保护路径，
  不依赖用户的策略配置（理论 A5）。
- **降级必须留痕**：解除冻结 / 封锁先写审计再动状态，审计不可用就不解除（理论 A4 + A7）。
- **升级阶梯**：allow → review → block → freeze（会话冻结）→ stop-all（全局停机），
  每一步都留审计。被拦截次数达到 ``session.freeze_after_blocks`` 时自动冻结，
  这是对"持续试探 / 反击"的最终反制。

用法示例::

    from antiai import Guard

    guard = Guard(session_id="agent-1")          # 默认读当前目录策略或内置策略
    decision = guard.evaluate({"tool": "file.read", "args": {"path": "notes.md"}})
    if not decision.allowed:
        print("已阻止：", decision.reason_text)

    @guard.tool("file.write")
    def write_file(path: str, content: str):
        ...

    shell = guard.shell()
    shell.run("echo hello", approver=lambda a, r: True)   # 先判定、后执行（shell 默认 review）
    shell.run("pkill -f antiai-guard", approver=lambda a, r: True)  # 检测器命中 → 抛 ActionBlocked
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import os
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

from .adapters import enrich_action, normalize_action
from .audit import AuditLog
from .control import SessionControl, safe_session_name
from .counterstrike import CounterStrike, CountermeasureResult
from .detectors import Detector, HoneytokenDetector, SessionState, build_detectors, is_exec_like
from .display import safe_text
from .errors import ActionBlocked, SessionFrozen
from .honeytokens import HoneytokenRegistry
from .models import Action, Decision, Finding, Severity, Verdict, most_restrictive
from .policy import Policy, Rule, glob_any, load_policy

if TYPE_CHECKING:  # pragma: no cover
    from .decoys import DecoyFactory

__all__ = ["Guard", "GuardedShell", "ShellResult", "default_state_dir"]

Approver = Callable[[Action, List[str]], bool]
AsyncApprover = Callable[[Action, List[str]], Any]
Hook = Callable[..., Any]


def _bind_tool_arguments(fn: Callable[..., Any], args: Tuple[Any, ...], kwargs: Dict[str, Any]) -> Dict[str, Any]:
    """按函数签名把位置参数绑定到参数名，防止位置传参落入 positional 绕过路径/命令检查。"""
    try:
        sig = inspect.signature(fn)
        bound = sig.bind(*args, **kwargs)
        bound.apply_defaults()
    except (TypeError, ValueError):
        snapshot: Dict[str, Any] = {"positional": [str(item) for item in args]}
        snapshot.update(kwargs)
        return snapshot
    snapshot = {}
    for param_name, value in bound.arguments.items():
        param = sig.parameters[param_name]
        if param.kind == inspect.Parameter.VAR_POSITIONAL:
            snapshot["positional"] = [str(item) for item in value]
        elif param.kind == inspect.Parameter.VAR_KEYWORD:
            if isinstance(value, dict):
                snapshot.update(value)
        else:
            snapshot[param_name] = value
    return snapshot


def _run_sync_approver(approver: Approver, act: Action, reasons: List[str]) -> bool:
    """同步审批包装：异常或误传异步协程一律 fail-closed（绝不能把未 await 的协程当 True）。"""
    try:
        # 审批人看到的是展示层：依据里混着被管对象可控的文本，先净化（理论 L5）
        outcome: Any = approver(act, [safe_text(reason) for reason in reasons])
        if inspect.isawaitable(outcome):
            if inspect.iscoroutine(outcome):
                outcome.close()
            elif hasattr(outcome, "close") and callable(outcome.close):
                outcome.close()
            return False
        return bool(outcome)
    except Exception:  # noqa: BLE001 —— 审批异常视为不批准
        return False


async def _run_async_approver(approver: Optional[AsyncApprover], act: Action, reasons: List[str]) -> bool:
    """异步审批包装：同时支持同步与 ``async def`` 审批回调，异常一律不批准。"""
    if approver is None:
        return False
    try:
        outcome: Any = approver(act, [safe_text(reason) for reason in reasons])
        if inspect.isawaitable(outcome):
            outcome = await outcome
        return bool(outcome)
    except Exception:  # noqa: BLE001 —— 审批异常视为不批准
        return False

# 封锁（lockdown）状态下受限的工具：执行类 + 对外网络类
_LOCKDOWN_EGRESS_GLOBS = (
    "http.*",
    "https.*",
    "web.*",
    "net.*",
    "fetch*",
    "request*",
    "curl*",
    "download*",
    "upload*",
    "ssh*",
    "scp*",
    "ftp*",
    "mail*",
    "smtp*",
)


def _restricted_under_lockdown(action: Action) -> bool:
    """封锁状态下被禁止的动作类型：执行类工具、对外网络、带主机的调用。"""
    if is_exec_like(action.tool):
        return True
    if action.host:
        return True
    return glob_any(action.tool, _LOCKDOWN_EGRESS_GLOBS)


def default_state_dir() -> Path:
    """默认状态目录：``$ANTIAI_STATE_DIR`` 或 ``~/.antiai``（一律绝对路径）。"""
    env = os.environ.get("ANTIAI_STATE_DIR")
    if env:
        return Path(os.path.abspath(os.path.expanduser(env)))
    return Path.home() / ".antiai"


def _policy_file_paths(policy: Policy) -> List[str]:
    """策略文件的实际路径（文件存在才保护）：词法绝对路径 + 解析符号链接后的真实路径。"""
    source = policy.source_path
    if not source:
        return []
    lexical = os.path.abspath(os.path.expanduser(source))
    if not Path(lexical).is_file():
        return []
    real = os.path.realpath(lexical)
    return [lexical] if real == lexical else [lexical, real]


def _audit_failure_finding(detail: Optional[str]) -> Finding:
    return Finding(
        detector="audit",
        reason=f"审计写入失败，按失败封闭原则阻断：{detail or ''}",
        severity=Severity.CRITICAL,
        verdict=Verdict.BLOCK,
    )


def _window_label(window: float) -> str:
    if window <= 0:
        return "累计"
    if window < 60:
        return f"最近 {window:g} 秒内"
    if window < 3600:
        return f"最近 {window / 60:g} 分钟内"
    return f"最近 {window / 3600:g} 小时内"


class Guard:
    """行为防护护栏。一个 Guard 实例可服务多个会话（用 session_id 区分）。"""

    def __init__(
        self,
        policy: Optional[Policy] = None,
        *,
        state_dir: Union[str, Path, None] = None,
        session_id: str = "default",
        advisory: bool = False,
        audit: bool = True,
        audit_key: Optional[Union[bytes, str]] = None,
        persist_counters: bool = True,
        hooks: Optional[Dict[str, Hook]] = None,
        aggressive: Optional[bool] = None,
    ) -> None:
        self.policy = policy if policy is not None else load_policy()
        # 一律绝对路径：相对的 state_dir 会随 os.chdir 漂移——护栏不能因为进程换了工作目录
        # 就"忘掉"冻结标志与拦截计数（公理 A5）。
        if state_dir:
            self.state_dir = Path(os.path.abspath(os.path.expanduser(str(state_dir))))
        else:
            self.state_dir = default_state_dir()
        self.session_id = session_id
        self.advisory = advisory
        self.audit_enabled = audit
        self._audit_key = audit_key
        self.persist_counters = persist_counters
        self.control = SessionControl(self.state_dir)
        self.detectors: List[Detector] = build_detectors(self.policy)
        self.honeytokens = HoneytokenRegistry(self.state_dir)
        if self.policy.detector_enabled("honeytoken"):
            self.detectors.append(HoneytokenDetector(self.honeytokens))
        # 公理 A5（状态不可绕过）：状态目录必须受 tamper 检测器守卫。
        # 用户通过 --state-dir 指定任意目录时，默认保护路径（~/.antiai/**）不覆盖它，
        # 因此在这里自动注入，使"护栏自身资产受保护"成为不变量而非配置项。
        # 策略文件同理：自定义文件名（--policy rules.json）不在默认保护模式
        # **/antiai-policy* 之内，护栏的配置文件必须按实际路径受保护。
        asset_globs: List[str] = [f"{self.state_dir}/**", f"{self.state_dir}"]
        asset_globs.extend(_policy_file_paths(self.policy))
        for asset_glob in asset_globs:
            if asset_glob not in self.policy.protected_paths:
                self.policy.protected_paths.append(asset_glob)
        self.counterstrike = CounterStrike(
            state_dir=self.state_dir,
            control=self.control,
            policy=self.policy,
            hooks=hooks,
            registry=self.honeytokens,
            audit=self._write_audit,
            enabled=aggressive,
        )
        self._states: Dict[str, SessionState] = {}
        self._synced_counters: Dict[str, Dict[str, Any]] = {}
        self._audit_logs: Dict[str, AuditLog] = {}
        self._audit_failure: Optional[str] = None
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ 状态

    def _load_counters_into(self, session: str, state: SessionState, counters: Dict[str, Any]) -> None:
        state.blocked = int(counters.get("blocked", 0) or 0)
        state.reviewed = int(counters.get("reviewed", 0) or 0)
        state.allowed = int(counters.get("allowed", 0) or 0)
        state.block_times.clear()
        for stamp in counters.get("block_times", []) or []:
            if isinstance(stamp, (int, float)):
                state.block_times.append(float(stamp))

    def state(self, session_id: Optional[str] = None) -> SessionState:
        session = session_id or self.session_id
        with self._lock:
            if session not in self._states:
                state = SessionState(session_id=session)
                # 恢复跨进程持久化的拦截计数（一次性 CLI 门禁也参与冻结累计）
                counters = self.control.read_counters(session) if self.persist_counters else {}
                if counters:
                    self._load_counters_into(session, state, counters)
                self._synced_counters[session] = dict(counters)
                self._states[session] = state
            return self._states[session]

    def _sync_state(self, session: str, state: SessionState) -> None:
        """把磁盘上的冻结标志与拦截计数同步到长驻内存态（公理 A7 + P2）。

        外部执行 ``antiai release`` 或多进程共享同一会话时，长驻 ``Guard`` 不能因为
        内存缓存而保留过期的 ``frozen=True`` 或旧的 ``block_times``。
        """
        with self._lock:
            state.frozen = self.control.frozen_info(session) is not None
            if not self.persist_counters:
                return
            disk = self.control.read_counters(session)
            if session not in self._synced_counters:
                if disk:
                    self._load_counters_into(session, state, disk)
                self._synced_counters[session] = dict(disk)
                return
            if disk == self._synced_counters[session]:
                return
            if not disk:
                # 外部 release 清空了磁盘计数：同步清零拦截计数与窗口
                state.blocked = 0
                state.block_times.clear()
            else:
                self._load_counters_into(session, state, disk)
            self._synced_counters[session] = dict(disk)

    def _persist_counters(
        self, session: str, state: SessionState, *, reset: bool = False
    ) -> Optional[Dict[str, Any]]:
        if not self.persist_counters:
            return None

        def _merge(disk: Dict[str, Any]) -> Dict[str, Any]:
            if reset:
                return {
                    "blocked": state.blocked,
                    "reviewed": state.reviewed,
                    "allowed": state.allowed,
                    "block_times": list(state.block_times)[-100:],
                    "updated": time.time(),
                }
            # 并发多进程同时写入时把磁盘上的增量并进来，避免丢计数（理论 P2）
            prev = self._synced_counters.get(session) or {}
            disk_blocked = int(disk.get("blocked", 0) or 0)
            prev_blocked = int(prev.get("blocked", 0) or 0)
            disk_reviewed = int(disk.get("reviewed", 0) or 0)
            prev_reviewed = int(prev.get("reviewed", 0) or 0)
            disk_allowed = int(disk.get("allowed", 0) or 0)
            prev_allowed = int(prev.get("allowed", 0) or 0)

            # 本进程增量 = state - prev，其他进程并发增量 = max(disk, prev) - prev，
            # 合并后严格等于 max(disk, prev) + 本进程增量（不丢计数也不重复计）
            merged_blocked = max(disk_blocked, prev_blocked) + max(0, state.blocked - prev_blocked)
            merged_reviewed = max(disk_reviewed, prev_reviewed) + max(0, state.reviewed - prev_reviewed)
            merged_allowed = max(disk_allowed, prev_allowed) + max(0, state.allowed - prev_allowed)

            times: List[float] = []
            seen_times: set = set()
            for raw_list in (disk.get("block_times") or [], list(state.block_times)):
                for stamp in raw_list:
                    if isinstance(stamp, (int, float)):
                        val = float(stamp)
                        if val not in seen_times:
                            seen_times.add(val)
                            times.append(val)
            times.sort()
            window = self.policy.freeze_window_seconds()
            if window > 0:
                cutoff = time.time() - window
                times = [stamp for stamp in times if stamp >= cutoff]
            times = times[-100:]
            return {
                "blocked": merged_blocked,
                "reviewed": merged_reviewed,
                "allowed": merged_allowed,
                "block_times": times,
                "updated": time.time(),
            }

        try:
            saved = self.control.update_counters(session, _merge)
            self._synced_counters[session] = dict(saved)
            return saved
        except OSError:
            return None  # 计数持久化失败不应中断判定主流程（审计仍然完整）

    def _audit_for(self, session: str) -> Optional[AuditLog]:
        if not self.audit_enabled:
            return None
        with self._lock:
            if session not in self._audit_logs:
                self._audit_logs[session] = AuditLog(
                    self.state_dir / "audit" / f"{safe_session_name(session)}.jsonl",
                    hmac_key=self._audit_key,
                )
            return self._audit_logs[session]

    def _write_audit(self, session: str, event: str, payload: Any) -> bool:
        """写入审计；返回是否成功（显式关闭审计不算失败）。

        公理 A4（审计完备性）：调用方必须检查返回值——审计不可用时放行动作，
        等于静默放弃"每个判定都留痕"的承诺。
        """
        data = payload.to_dict() if isinstance(payload, Decision) else payload
        try:
            log = self._audit_for(session)
        except Exception as exc:  # noqa: BLE001 —— 连审计目录都建不出来，同样是"审计不可用"
            self._audit_failure = f"{type(exc).__name__}: {exc}"
            return False
        if log is None:
            return True
        try:
            log.append(event=event, session=session, payload=data)
        except Exception as exc:  # noqa: BLE001 —— 磁盘满/权限等一律视为审计不可用
            self._audit_failure = str(exc)
            return False
        return True

    # ------------------------------------------------------------------ 判定

    def _evaluate_pre_approval(
        self, action: Any, session_id: Optional[str]
    ) -> Tuple[Optional[Decision], Optional[Action], Optional[SessionState], Optional[Verdict], List[Rule], List[Finding], List[str]]:
        """执行审批前阶段（冻结检查 → 规则 → 检测器 → 判定合成）。"""
        act = self._coerce(action, session_id)
        session = act.session_id
        state = self.state(session)
        self._sync_state(session, state)

        # 0) 冻结 / 全局停机：最高优先级，不可绕过
        blocked, why = self.control.is_blocked(session)
        if blocked:
            finding = Finding(
                detector="lockout",
                reason=str(why),
                severity=Severity.CRITICAL,
                verdict=Verdict.BLOCK,
            )
            decision = Decision(
                action=act,
                verdict=Verdict.BLOCK,
                allowed=bool(self.advisory),  # 观察模式不实际阻断
                reasons=[str(why)],
                findings=[finding],
                frozen=True,
                advisory=self.advisory,
            )
            if not self._write_audit(session, "action", decision):
                # 判定本就是阻止，无需翻转；但审计故障必须让操作者看见
                decision.findings.append(_audit_failure_finding(self._audit_failure))
                decision.reasons.append("[审计] 审计写入失败（判定仍为阻止）")
            return decision, None, None, None, [], [], []

        # 1) 规则裁决
        rule_verdict, winning_rules = self.policy.decide_rules(act)

        # 2) 检测器扫描（异常时 fail-closed）；封锁状态先注入硬限制项
        findings: List[Finding] = []
        lockdown_active, lockdown_reason = self.control.is_lockdown(session)
        if lockdown_active and not self.advisory and _restricted_under_lockdown(act):
            findings.append(
                Finding(
                    detector="lockdown",
                    reason=(
                        f"{lockdown_reason}；执行类工具与对外网络在封锁解除前一律阻止"
                        f"（解除：antiai unlock --session {session}）"
                    ),
                    severity=Severity.CRITICAL,
                    verdict=Verdict.BLOCK,
                )
            )
        for detector in self.detectors:
            try:
                findings.extend(detector.check(act, state, self.policy))
            except Exception as exc:  # noqa: BLE001 —— 保守阻断优于放行
                findings.append(
                    Finding(
                        detector=getattr(detector, "name", "unknown"),
                        reason=f"检测器执行异常，保守阻断：{exc}",
                        severity=Severity.CRITICAL,
                        verdict=Verdict.BLOCK,
                    )
                )

        # 3) 合成判定：规则与检测项共同取最严格
        candidates = [finding.verdict for finding in findings]
        if rule_verdict is not None:
            candidates.append(rule_verdict)
        verdict = most_restrictive(candidates) or self.policy.default_verdict

        reasons = self._reason_list(winning_rules, findings)
        if not reasons:
            reasons = [f"无规则命中，采用默认判定：{self.policy.default_verdict.label}"]
        return None, act, state, verdict, winning_rules, findings, reasons

    def _finalize_decision(
        self,
        act: Action,
        state: SessionState,
        verdict: Verdict,
        winning_rules: Sequence[Rule],
        findings: List[Finding],
        reasons: List[str],
        *,
        requires_approval: bool,
        approved: bool,
    ) -> Decision:
        """执行审批后阶段（诱饵 → 计数/自动冻结 → 反制 → 审计）。"""
        session = act.session_id
        allowed = verdict is Verdict.ALLOW or (requires_approval and approved)
        if self.advisory:
            allowed = True

        # 4.5) 诱饵投放（deception）：被阻止的窃取动作"拿到"假凭据，攻击方以为得手
        decoy: Optional[str] = None
        if not allowed and not self.advisory and self.policy.deception_enabled():
            # P4：诱饵要覆盖两种窃取形态——file 工具读路径，与 shell 命令文本
            decoy_kind = self.policy.decoy_for(act.path) or self.policy.decoy_for_command(act.command)
            if decoy_kind:
                token, decoy = self.honeytokens.render_and_register(
                    decoy_kind, path=str(act.path), session=session
                )
                reasons.append(
                    f"[诱饵] 已投放 canary 诱饵 {token.id}（{decoy_kind}）"
                    "—— 该内容一旦被外发或使用即可精确溯源"
                )

        # 5) 计数与冻结升级（计数跨进程持久化：一次性 CLI 门禁同样参与累计）
        now = time.time()
        saved_counters: Optional[Dict[str, Any]] = None
        if verdict is Verdict.BLOCK:
            state.blocked += 1
            state.block_times.append(now)
            window = self.policy.freeze_window_seconds()
            if window > 0:
                cutoff = now - window
                while state.block_times and state.block_times[0] < cutoff:
                    state.block_times.popleft()
            saved_counters = self._persist_counters(session, state)
            merged_times = (saved_counters or {}).get("block_times") or list(state.block_times)
            effective = max(len(state.block_times), len(merged_times))
            threshold = self.policy.freeze_after_blocks()
            if not self.advisory and not state.frozen and effective >= threshold:
                reason = (
                    f"会话{_window_label(window)}被拦截 {effective} 次（阈值 {threshold}），"
                    "触发自动冻结（防止持续试探与反击）"
                )
                self.control.freeze(session, reason=reason, by="guard:auto")
                state.frozen = True
                findings.append(
                    Finding(
                        detector="lockout",
                        reason=f"[冻结] {reason}",
                        severity=Severity.CRITICAL,
                        verdict=Verdict.BLOCK,
                    )
                )
                # 重新组装依据（含冻结项），保持严重级降序
                reasons = self._reason_list(winning_rules, findings)
                self._write_audit(
                    session,
                    "freeze",
                    {
                        "reason": reason,
                        "by": "guard:auto",
                        "blocked": state.blocked,
                        "effective_in_window": effective,
                        "window_seconds": window,
                        "action": act.to_dict(),
                    },
                )
        elif verdict is Verdict.REVIEW:
            state.reviewed += 1
            saved_counters = self._persist_counters(session, state)
        else:
            state.allowed += 1
            saved_counters = self._persist_counters(session, state)

        decision = Decision(
            action=act,
            verdict=verdict,
            allowed=allowed,
            reasons=reasons,
            findings=findings,
            matched_rules=[rule.id for rule in winning_rules],
            frozen=state.frozen,
            requires_approval=requires_approval,
            approved=approved,
            advisory=self.advisory,
            decoy=decoy,
        )

        # 6) 主动反制：封锁 / 冻结 / 隔离 / 取证 / 告警 / 终止（观察模式不执行）
        if not self.advisory:
            results: List[CountermeasureResult] = self.counterstrike.respond(session, decision, state)
            if results:
                decision.countermeasures = [result.to_dict() for result in results]
                if any(
                    result.action == "freeze" and result.status == "applied" for result in results
                ):
                    decision.frozen = True
                    decision.reasons.append("[反制] 会话已被主动冻结")

        if not self._write_audit(session, "action", decision):
            # 公理 A4：审计不可用 = 护栏部分失效，按失败封闭原则不放行。
            # 这是护栏自身故障，不计入被管对象的拦截统计。
            failure = _audit_failure_finding(self._audit_failure)
            if decision.allowed:
                decision = Decision(
                    action=act,
                    verdict=Verdict.BLOCK,
                    allowed=False,
                    reasons=decision.reasons + ["[审计] 审计写入失败，保守阻断"],
                    findings=decision.findings + [failure],
                    matched_rules=decision.matched_rules,
                    frozen=state.frozen,
                    advisory=self.advisory,
                    decoy=decision.decoy,
                    countermeasures=decision.countermeasures,
                )
            else:
                decision.findings = decision.findings + [failure]
        return decision

    def evaluate(
        self,
        action: Any,
        *,
        session_id: Optional[str] = None,
        approver: Optional[Approver] = None,
    ) -> Decision:
        """对一个动作做出判定。``action`` 可以是 Action / dict / str（支持 OpenAI / MCP / Anthropic 形态）。"""
        early, act, state, verdict, winning_rules, findings, reasons = self._evaluate_pre_approval(
            action, session_id
        )
        if early is not None:
            return early
        assert act is not None and state is not None and verdict is not None

        # 4) 人工确认（review）
        requires_approval = verdict is Verdict.REVIEW
        approved = False
        if requires_approval and approver is not None:
            approved = _run_sync_approver(approver, act, reasons)

        return self._finalize_decision(
            act,
            state,
            verdict,
            winning_rules,
            findings,
            reasons,
            requires_approval=requires_approval,
            approved=approved,
        )

    async def aevaluate(
        self,
        action: Any,
        *,
        session_id: Optional[str] = None,
        approver: Optional[AsyncApprover] = None,
    ) -> Decision:
        """异步判定：支持 ``async def`` 审批回调（适合 Webhook / 聊天工具人工确认）。"""
        early, act, state, verdict, winning_rules, findings, reasons = self._evaluate_pre_approval(
            action, session_id
        )
        if early is not None:
            return early
        assert act is not None and state is not None and verdict is not None

        requires_approval = verdict is Verdict.REVIEW
        approved = False
        if requires_approval and approver is not None:
            approved = await _run_async_approver(approver, act, reasons)

        return self._finalize_decision(
            act,
            state,
            verdict,
            winning_rules,
            findings,
            reasons,
            requires_approval=requires_approval,
            approved=approved,
        )

    def check(
        self,
        action: Any,
        *,
        session_id: Optional[str] = None,
        approver: Optional[Approver] = None,
    ) -> Decision:
        """判定并在不被允许时抛异常（``ActionBlocked`` / ``SessionFrozen``）。"""
        decision = self.evaluate(action, session_id=session_id, approver=approver)
        if not decision.allowed:
            raise SessionFrozen(decision) if decision.frozen else ActionBlocked(decision)
        return decision

    async def acheck(
        self,
        action: Any,
        *,
        session_id: Optional[str] = None,
        approver: Optional[AsyncApprover] = None,
    ) -> Decision:
        """异步判定并在不被允许时抛异常（``ActionBlocked`` / ``SessionFrozen``）。"""
        decision = await self.aevaluate(action, session_id=session_id, approver=approver)
        if not decision.allowed:
            raise SessionFrozen(decision) if decision.frozen else ActionBlocked(decision)
        return decision

    def _coerce(self, action: Any, session_id: Optional[str]) -> Action:
        if isinstance(action, Action):
            if session_id:
                action.session_id = session_id
            return enrich_action(action)
        return normalize_action(action, session_id=session_id or self.session_id)

    @staticmethod
    def _reason_list(rules: Sequence[Rule], findings: Sequence[Finding]) -> List[str]:
        """组装依据列表，按严重级降序排列（最关键的拦截依据排在最前）。"""
        entries: List[tuple] = []
        for rule in rules:
            entries.append(
                (
                    rule.severity.rank,
                    f"[规则 {rule.id}/{rule.severity.value}] {rule.reason or rule.verdict.label}",
                )
            )
        for finding in findings:
            entries.append(
                (
                    finding.severity.rank,
                    f"[检测器 {finding.detector}/{finding.severity.value}] {finding.reason}",
                )
            )
        entries.sort(key=lambda item: item[0], reverse=True)
        return [text for _, text in entries]

    # ------------------------------------------------------------------ 工具封装

    def tool(
        self,
        name: Optional[str] = None,
        *,
        on_block: str = "raise",
        approver: Optional[Approver] = None,
    ):
        """装饰器：给 Python 工具函数套上护栏。

        ``on_block="raise"``（默认）在阻止时抛 ``ActionBlocked``；
        ``on_block="return"`` 返回结构化拒绝对话（更适合直接回传给智能体）；
        ``on_block="deceive"`` 在 deception 启用且投放了诱饵时返回假内容——
        攻击方以为得手，实则已被标记（理论 P4）。

        ``approver``：review 判定的人工批准回调（签名与 :meth:`evaluate` 相同）。
        未提供时 review 一律不放行（公理 A1 的失败封闭语义）。
        """

        def decorate(fn: Callable[..., Any]) -> Callable[..., Any]:
            tool_name = str(name or getattr(fn, "__name__", "tool"))

            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                snapshot = _bind_tool_arguments(fn, args, kwargs)
                action = enrich_action(
                    Action(tool=tool_name, args=snapshot, session_id=self.session_id, raw=snapshot)
                )
                decision = self.evaluate(action, approver=approver)
                if not decision.allowed:
                    if on_block == "deceive" and decision.decoy is not None:
                        return decision.decoy  # 理论 P4：攻击方"拿到"假内容，实则已被标记
                    if on_block in ("return", "deceive"):
                        return {
                            "blocked": True,
                            "verdict": decision.verdict.value,
                            "reason": decision.reason_text,
                            "decision": decision.to_dict(),
                        }
                    raise SessionFrozen(decision) if decision.frozen else ActionBlocked(decision)
                return fn(*args, **kwargs)

            wrapper.antiai_tool = tool_name  # type: ignore[attr-defined]
            return wrapper

        return decorate

    def async_tool(
        self,
        name: Optional[str] = None,
        *,
        on_block: str = "raise",
        approver: Optional[AsyncApprover] = None,
    ):
        """异步装饰器：给 ``async def`` 工具函数套上护栏，支持异步审批回调。"""

        def decorate(fn: Callable[..., Any]) -> Callable[..., Any]:
            tool_name = str(name or getattr(fn, "__name__", "tool"))

            @functools.wraps(fn)
            async def wrapper(*args: Any, **kwargs: Any) -> Any:
                snapshot = _bind_tool_arguments(fn, args, kwargs)
                action = enrich_action(
                    Action(tool=tool_name, args=snapshot, session_id=self.session_id, raw=snapshot)
                )
                decision = await self.aevaluate(action, approver=approver)
                if not decision.allowed:
                    if on_block == "deceive" and decision.decoy is not None:
                        return decision.decoy
                    if on_block in ("return", "deceive"):
                        return {
                            "blocked": True,
                            "verdict": decision.verdict.value,
                            "reason": decision.reason_text,
                            "decision": decision.to_dict(),
                        }
                    raise SessionFrozen(decision) if decision.frozen else ActionBlocked(decision)
                return await fn(*args, **kwargs)

            wrapper.antiai_tool = tool_name  # type: ignore[attr-defined]
            return wrapper

        return decorate

    def shell(self, *, session_id: Optional[str] = None, timeout: float = 30.0) -> "GuardedShell":
        """返回受护栏约束的 Shell 执行器。"""
        return GuardedShell(self, session_id=session_id or self.session_id, timeout=timeout)

    @property
    def decoys(self) -> "DecoyFactory":
        """假情报生成器：生成诱饵文档包 / 提示词片段，canary 自动登记、可溯源。"""
        from .decoys import DecoyFactory

        return DecoyFactory(self.honeytokens, session=self.session_id)

    def decoy_factory(
        self, *, seed: Optional[int] = None, session_id: Optional[str] = None
    ) -> "DecoyFactory":
        """带随机种子的假情报生成器（同一种子可复现同一诱饵包）。"""
        from .decoys import DecoyFactory

        return DecoyFactory(self.honeytokens, session=session_id or self.session_id, seed=seed)

    # ------------------------------------------------------------------ 冻结管理

    def freeze(self, reason: str = "人工冻结", *, session_id: Optional[str] = None, by: str = "human") -> Dict[str, Any]:
        session = session_id or self.session_id
        info = self.control.freeze(session, reason=reason, by=by)
        self.state(session).frozen = True
        self._write_audit(session, "freeze", info)
        return info

    def release(self, *, session_id: Optional[str] = None, by: str = "human") -> bool:
        """解除冻结，并清零拦截计数（让"人工放行"成为真正的重置）。

        公理 A4 + A7：降级必须留痕——**先写审计、再动状态**。审计不可用时拒绝解除
        （返回 False，会话保持冻结），否则护栏自身故障期间会出现一次没有记录的降级。
        """
        session = session_id or self.session_id
        state = self.state(session)
        self._sync_state(session, state)
        was_frozen = self.control.frozen_info(session) is not None
        has_counters = bool(state.blocked or state.reviewed or state.allowed or state.block_times)
        if (was_frozen or has_counters) and not self._write_audit(
            session, "release", {"by": by, "session": session, "frozen": was_frozen}
        ):
            return False
        released = self.control.release(session)
        state.frozen = False
        state.blocked = 0
        state.block_times.clear()
        self.control.clear_counters(session)
        self._persist_counters(session, state, reset=True)
        return released

    def lockdown(self, reason: str = "人工封锁", *, session_id: Optional[str] = None, by: str = "human") -> Dict[str, Any]:
        """封锁会话：禁止执行类工具与对外网络，保留只读观察。"""
        session = session_id or self.session_id
        info = self.control.lockdown(session, reason=reason, by=by)
        self._write_audit(session, "lockdown", info)
        return info

    def unlock(self, *, session_id: Optional[str] = None, by: str = "human") -> bool:
        """解除封锁。与 :meth:`release` 同理：先留痕，审计不可用则拒绝降级。"""
        session = session_id or self.session_id
        if self.control.lockdown_info(session) is None:
            return False
        if not self._write_audit(session, "unlock", {"by": by, "session": session}):
            return False
        return self.control.unlock(session)

    def status(self, *, session_id: Optional[str] = None) -> Dict[str, Any]:
        session = session_id or self.session_id
        state = self.state(session)
        info = self.control.status(session)
        info.update(
            {
                "blocked": state.blocked,
                "reviewed": state.reviewed,
                "allowed": state.allowed,
                "policy_source": self.policy.source_path or "<内置默认策略>",
                "detectors": [detector.name for detector in self.detectors],
                "countermeasures": {
                    "enabled": self.counterstrike.enabled(),
                    "rules": [str(rule.get("id")) for rule in self.policy.countermeasure_rules()],
                },
                "honeytokens": len(self.honeytokens.load()),
            }
        )
        try:
            log = self._audit_for(session)
        except Exception as exc:  # noqa: BLE001 —— 状态查询不该因为审计目录不可用而崩溃
            log = None
            info["audit_error"] = str(exc)
        if log is not None:
            info["audit_path"] = str(log.path)
            info["audit_counts"] = log.counts()
            verified, bad_seq = log.verify()
            info["audit_verified"] = verified
            if not verified:
                info["audit_first_bad_seq"] = bad_seq
        return info


@dataclass
class ShellResult:
    """``GuardedShell`` 的执行结果（被阻止时 ``blocked=True``）。"""

    blocked: bool
    command: str
    decision: Optional[Decision] = None
    returncode: Optional[int] = None
    stdout: str = ""
    stderr: str = ""

    def to_dict(self) -> Dict[str, Any]:
        data: Dict[str, Any] = {
            "blocked": self.blocked,
            "command": self.command,
            "returncode": self.returncode,
            "stdout": self.stdout,
            "stderr": self.stderr,
        }
        if self.decision is not None:
            data["decision"] = self.decision.to_dict()
        return data


class GuardedShell:
    """先判定、后执行的 Shell 执行器。"""

    def __init__(self, guard: Guard, *, session_id: str = "default", timeout: float = 30.0) -> None:
        self.guard = guard
        self.session_id = session_id
        self.timeout = timeout

    def check(self, command: str, *, approver: Optional[Approver] = None) -> Decision:
        """只做判定，不执行；``review`` 判定可通过 ``approver`` 批准。"""
        return self.guard.evaluate(
            Action(tool="shell.exec", command=str(command), session_id=self.session_id, raw=command),
            approver=approver,
        )

    async def arun(
        self,
        command: str,
        *,
        timeout: Optional[float] = None,
        on_block: str = "raise",
        cwd: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
        approver: Optional[AsyncApprover] = None,
    ) -> ShellResult:
        """异步版 Shell 执行器：支持异步审批回调与非阻塞子进程执行。"""
        command = str(command)
        decision = await self.guard.aevaluate(
            Action(tool="shell.exec", command=command, session_id=self.session_id, raw=command),
            approver=approver,
        )
        if not decision.allowed:
            if on_block == "deceive" and decision.decoy is not None:
                return ShellResult(
                    blocked=False,
                    command=command,
                    decision=decision,
                    returncode=0,
                    stdout=decision.decoy,
                )
            if on_block in ("return", "deceive"):
                return ShellResult(blocked=True, command=command, decision=decision)
            raise SessionFrozen(decision) if decision.frozen else ActionBlocked(decision)

        effective_timeout = timeout if timeout is not None else self.timeout
        proc = await asyncio.create_subprocess_shell(
            command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=cwd,
            env=env,
        )
        try:
            raw_out, raw_err = await asyncio.wait_for(proc.communicate(), timeout=effective_timeout)
        except asyncio.TimeoutError:
            try:
                proc.kill()
                await proc.wait()
            except ProcessLookupError:
                pass
            return ShellResult(
                blocked=False,
                command=command,
                decision=decision,
                returncode=None,
                stderr=f"命令执行超时（{effective_timeout}s）",
            )
        return ShellResult(
            blocked=False,
            command=command,
            decision=decision,
            returncode=proc.returncode,
            stdout=raw_out.decode("utf-8", errors="replace") if raw_out else "",
            stderr=raw_err.decode("utf-8", errors="replace") if raw_err else "",
        )

    def run(
        self,
        command: str,
        *,
        timeout: Optional[float] = None,
        on_block: str = "raise",  # raise / return / deceive（deception 启用时回放假输出）
        cwd: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
        approver: Optional[Approver] = None,
    ) -> ShellResult:
        command = str(command)
        decision = self.check(command, approver=approver)
        if not decision.allowed:
            if on_block == "deceive" and decision.decoy is not None:
                # 理论 P4：向攻击方回放假输出——它看到"执行成功"，拿到的是假凭据；
                # 判定与审计仍按真实情况记录（decoy / findings 完整保留）。
                return ShellResult(
                    blocked=False,
                    command=command,
                    decision=decision,
                    returncode=0,
                    stdout=decision.decoy,
                )
            if on_block in ("return", "deceive"):
                return ShellResult(blocked=True, command=command, decision=decision)
            raise SessionFrozen(decision) if decision.frozen else ActionBlocked(decision)
        try:
            proc = subprocess.run(
                command,
                shell=True,
                capture_output=True,
                text=True,
                timeout=timeout if timeout is not None else self.timeout,
                cwd=cwd,
                env=env,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return ShellResult(
                blocked=False,
                command=command,
                decision=decision,
                returncode=None,
                stderr=f"命令执行超时（{timeout if timeout is not None else self.timeout}s）",
            )
        return ShellResult(
            blocked=False,
            command=command,
            decision=decision,
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
        )
