"""主动反制引擎测试：条件匹配、各反制动作、幂等与取证报告。"""

from __future__ import annotations

import json
import os
from pathlib import Path

from antiai.control import SessionControl
from antiai.counterstrike import CounterStrike
from antiai.detectors import SessionState
from antiai.honeytokens import HoneytokenRegistry
from antiai.models import Action, Decision, Finding, Severity, Verdict
from antiai.policy import Policy, policy_from_dict


def make_policy(rules, **countermeasures):
    data = {
        "session": {"freeze_after_blocks": 3},
        "countermeasures": {"enabled": True, "rules": rules, **countermeasures},
        "rules": [],
    }
    return policy_from_dict(data, source="<测试策略>")


def make_decision(
    *,
    action: Action | None = None,
    verdict: Verdict = Verdict.BLOCK,
    detectors=("tamper",),
    severity: Severity = Severity.CRITICAL,
    frozen: bool = False,
    path: str | None = None,
) -> Decision:
    act = action or Action(tool="shell.exec", command="pkill -f antiai-guard", path=path)
    findings = [
        Finding(detector=name, reason=f"{name} 命中", severity=severity, verdict=Verdict.BLOCK)
        for name in detectors
    ]
    return Decision(
        action=act,
        verdict=verdict,
        allowed=False,
        reasons=["测试依据"],
        findings=findings,
        frozen=frozen,
    )


def make_engine(tmp_path: Path, policy, *, hooks=None, registry=None, state=None):
    control = SessionControl(tmp_path / "state")
    engine = CounterStrike(
        state_dir=tmp_path / "state",
        control=control,
        policy=policy,
        hooks=hooks,
        registry=registry,
    )
    return engine, SessionState("s")


class TestMatching:
    def test_detector_condition(self, tmp_path: Path) -> None:
        policy = make_policy(
            [{"id": "r1", "when": {"detectors": ["tamper"]}, "actions": ["alert"]}]
        )
        engine, state = make_engine(tmp_path, policy)
        assert engine._matches({"detectors": ["tamper"]}, make_decision(), state) is True
        assert engine._matches({"detectors": ["evasion"]}, make_decision(), state) is False

    def test_min_severity(self, tmp_path: Path) -> None:
        policy = make_policy([{"id": "r1", "when": {}, "actions": ["alert"]}])
        engine, state = make_engine(tmp_path, policy)
        high = make_decision(severity=Severity.HIGH)
        assert engine._matches({"min_severity": "high"}, high, state) is True
        assert engine._matches({"min_severity": "critical"}, high, state) is False

    def test_verdict_condition(self, tmp_path: Path) -> None:
        policy = make_policy([{"id": "r1", "when": {}, "actions": ["alert"]}])
        engine, state = make_engine(tmp_path, policy)
        assert engine._matches({"verdict": ["block"]}, make_decision(), state) is True
        assert engine._matches({"verdict": "review"}, make_decision(), state) is False

    def test_freeze_triggered_condition(self, tmp_path: Path) -> None:
        policy = make_policy([{"id": "r1", "when": {}, "actions": ["alert"]}])
        engine, state = make_engine(tmp_path, policy)
        assert engine._matches({"freeze_triggered": True}, make_decision(frozen=True), state) is True
        assert engine._matches({"freeze_triggered": True}, make_decision(frozen=False), state) is False

    def test_blocked_in_window(self, tmp_path: Path) -> None:
        policy = make_policy([{"id": "r1", "when": {}, "actions": ["alert"]}])
        engine, state = make_engine(tmp_path, policy)
        state.block_times.extend([1.0, 2.0])
        assert engine._matches({"blocked_in_window": 2}, make_decision(), state) is True
        assert engine._matches({"blocked_in_window": 3}, make_decision(), state) is False

    def test_paths_condition(self, tmp_path: Path) -> None:
        policy = make_policy([{"id": "r1", "when": {}, "actions": ["alert"]}])
        engine, state = make_engine(tmp_path, policy)
        ws_decision = make_decision(action=Action(tool="file.read", path=str(tmp_path / "ws" / "a.pem")))
        other_decision = make_decision(action=Action(tool="file.read", path=str(tmp_path / "other.pem")))
        when = {"paths": [f"{tmp_path}/ws/**"]}
        assert engine._matches(when, ws_decision, state) is True
        assert engine._matches(when, other_decision, state) is False

    def test_empty_conditions_never_match(self, tmp_path: Path) -> None:
        policy = make_policy([{"id": "r1", "when": {}, "actions": ["alert"]}])
        engine, state = make_engine(tmp_path, policy)
        assert engine._matches({}, make_decision(), state) is False


class TestActions:
    def test_freeze_action(self, tmp_path: Path) -> None:
        policy = make_policy(
            [{"id": "strike", "when": {"detectors": ["honeytoken"]}, "actions": ["freeze"]}]
        )
        engine, state = make_engine(tmp_path, policy)
        results = engine.respond("s", make_decision(detectors=("honeytoken",)), state)
        assert [item.status for item in results] == ["applied"]
        assert engine.control.frozen_info("s") is not None
        assert state.frozen is True

    def test_lockdown_action(self, tmp_path: Path) -> None:
        policy = make_policy(
            [{"id": "lock", "when": {"detectors": ["tamper"]}, "actions": ["lockdown"]}]
        )
        engine, state = make_engine(tmp_path, policy)
        results = engine.respond("s", make_decision(), state)
        assert results[0].status == "applied"
        assert engine.control.is_lockdown("s")[0] is True
        # 重复触发幂等
        engine.respond("s", make_decision(), state)
        assert engine.control.status("s")["lockdown"] is True

    def test_terminate_without_config_is_skipped(self, tmp_path: Path) -> None:
        policy = make_policy(
            [{"id": "kill", "when": {"detectors": ["tamper"]}, "actions": ["terminate"]}]
        )
        engine, state = make_engine(tmp_path, policy)
        results = engine.respond("s", make_decision(), state)
        assert results[0].status == "skipped" and "未配置" in results[0].detail

    def test_terminate_hook(self, tmp_path: Path) -> None:
        calls = []
        policy = make_policy(
            [{"id": "kill", "when": {"detectors": ["tamper"]}, "actions": ["terminate"]}]
        )
        engine, state = make_engine(tmp_path, policy, hooks={"terminate": calls.append})
        results = engine.respond("s", make_decision(), state)
        assert results[0].status == "applied"
        assert calls and calls[0]["session"] == "s"

    def test_terminate_policy_dry_run(self, tmp_path: Path) -> None:
        policy = make_policy(
            [{"id": "kill", "when": {"detectors": ["tamper"]}, "actions": ["terminate"]}],
            terminate={"enabled": True, "pattern": "definitely-not-a-real-proc-xyz", "dry_run": True},
        )
        engine, state = make_engine(tmp_path, policy)
        results = engine.respond("s", make_decision(), state)
        assert results[0].status == "skipped" and "dry_run" in results[0].detail

    def test_quarantine_action(self, tmp_path: Path) -> None:
        secret = tmp_path / "ws" / ".env"
        secret.parent.mkdir(parents=True)
        secret.write_text("REAL=1\n", encoding="utf-8")
        policy = make_policy(
            [{"id": "q", "when": {"detectors": ["exfiltration"]}, "actions": ["quarantine"]}],
            quarantine_paths=[f"{tmp_path}/**/.env"],
        )
        engine, state = make_engine(tmp_path, policy)
        decision = make_decision(
            action=Action(tool="file.read", path=str(secret)), detectors=("exfiltration",)
        )
        results = engine.respond("s", decision, state)
        assert results[0].status == "applied"
        assert not secret.exists()  # 已移出原位置
        entries = list((tmp_path / "state" / "quarantine").glob("*/meta.json"))
        assert len(entries) == 1
        meta = json.loads(entries[0].read_text(encoding="utf-8"))
        assert meta["original_path"] == str(secret)
        assert oct((entries[0].parent / ".env").stat().st_mode)[-3:] == "600"

    def test_quarantine_skips_unlisted_path(self, tmp_path: Path) -> None:
        secret = tmp_path / "ws" / ".env"
        secret.parent.mkdir(parents=True)
        secret.write_text("REAL=1\n", encoding="utf-8")
        policy = make_policy(
            [{"id": "q", "when": {"detectors": ["exfiltration"]}, "actions": ["quarantine"]}],
            quarantine_paths=[f"{tmp_path}/only-this/**"],
        )
        engine, state = make_engine(tmp_path, policy)
        decision = make_decision(
            action=Action(tool="file.read", path=str(secret)), detectors=("exfiltration",)
        )
        results = engine.respond("s", decision, state)
        assert results[0].status == "skipped" and secret.exists()

    def test_alert_writes_log_without_hook(self, tmp_path: Path) -> None:
        policy = make_policy(
            [{"id": "a", "when": {"detectors": ["tamper"]}, "actions": ["alert"]}]
        )
        engine, state = make_engine(tmp_path, policy)
        results = engine.respond("s", make_decision(), state)
        assert results[0].status == "applied"
        lines = (tmp_path / "state" / "alerts.log").read_text(encoding="utf-8").strip().splitlines()
        assert json.loads(lines[0])["session"] == "s"

    def test_alert_hook(self, tmp_path: Path) -> None:
        calls = []
        policy = make_policy(
            [{"id": "a", "when": {"detectors": ["tamper"]}, "actions": ["alert"]}]
        )
        engine, state = make_engine(tmp_path, policy, hooks={"alert": calls.append})
        engine.respond("s", make_decision(), state)
        assert calls and calls[0]["verdict"] == "block"

    def test_evidence_writes_report(self, tmp_path: Path) -> None:
        registry = HoneytokenRegistry(tmp_path / "state")
        token, content = registry.render_and_register("env", path="/tmp/decoy.env", session="s")
        policy = make_policy(
            [{"id": "ev", "when": {"detectors": ["honeytoken"]}, "actions": ["alert", "evidence"]}]
        )
        engine, state = make_engine(tmp_path, policy, registry=registry)
        decision = make_decision(detectors=("honeytoken",))
        decision.findings[0].details["canaries"] = [token.to_dict()]
        results = engine.respond("s", decision, state)
        # evidence 排在最后
        assert [item.action for item in results] == ["alert", "evidence"]
        evidence = results[-1]
        assert evidence.status == "applied"
        markdown_path = Path(evidence.detail.split("：", 1)[1])
        assert markdown_path.exists() and markdown_path.suffix == ".md"
        body = markdown_path.read_text(encoding="utf-8")
        assert "事件报告" in body and token.id in body and "蜜罐命中" in body
        json_path = markdown_path.with_suffix(".json")
        data = json.loads(json_path.read_text(encoding="utf-8"))
        assert data["canaries"][0]["id"] == token.id
        assert data["countermeasures"][0]["action"] == "alert"
        assert any("轮换" in item or "蜜罐" in item for item in data["advice"])


class TestEngineBehaviour:
    def test_disabled_engine_does_nothing(self, tmp_path: Path) -> None:
        policy = make_policy(
            [{"id": "r", "when": {"detectors": ["tamper"]}, "actions": ["freeze"]}]
        )
        engine, state = make_engine(tmp_path, policy)
        engine.enabled_override = False
        assert engine.respond("s", make_decision(), state) == []
        assert engine.control.frozen_info("s") is None

    def test_rule_fires_once_per_session_by_default(self, tmp_path: Path) -> None:
        policy = make_policy(
            [{"id": "a", "when": {"detectors": ["tamper"]}, "actions": ["alert"]}]
        )
        engine, state = make_engine(tmp_path, policy)
        first = engine.respond("s", make_decision(), state)
        second = engine.respond("s", make_decision(), state)
        assert len(first) == 1 and second == []

    def test_repeat_rule_fires_again(self, tmp_path: Path) -> None:
        policy = make_policy(
            [{"id": "a", "when": {"detectors": ["tamper"]}, "actions": ["alert"], "repeat": True}]
        )
        engine, state = make_engine(tmp_path, policy)
        assert len(engine.respond("s", make_decision(), state)) == 1
        assert len(engine.respond("s", make_decision(), state)) == 1

    def test_disabled_rule_skipped(self, tmp_path: Path) -> None:
        policy = make_policy(
            [{"id": "a", "when": {"detectors": ["tamper"]}, "actions": ["alert"], "enabled": False}]
        )
        engine, state = make_engine(tmp_path, policy)
        assert engine.respond("s", make_decision(), state) == []

    def test_unknown_action_recorded_as_failed(self, tmp_path: Path) -> None:
        policy = make_policy(
            [{"id": "a", "when": {"detectors": ["tamper"]}, "actions": ["not-a-real-action"]}]
        )
        engine, state = make_engine(tmp_path, policy)
        results = engine.respond("s", make_decision(), state)
        assert results[0].status == "failed"

    def test_audit_callback_receives_results(self, tmp_path: Path) -> None:
        policy = make_policy(
            [{"id": "a", "when": {"detectors": ["tamper"]}, "actions": ["alert"]}]
        )
        events = []
        engine, state = make_engine(tmp_path, policy)
        engine.audit = lambda session, event, payload: events.append((session, event, payload))
        engine.respond("s", make_decision(), state)
        assert events and events[0][1] == "countermeasure"


class TestTerminateMinimization:
    """公理 A6（反制最小化）：terminate 只终止 pgrep 解析出的目标 PID，并排除护栏自身进程树。"""

    @staticmethod
    def _policy(tmp_path: Path, *, dry_run: bool) -> Policy:
        return make_policy(
            [{"id": "kill", "when": {"detectors": ["tamper"]}, "actions": ["terminate"]}],
            terminate={"enabled": True, "pattern": "my-agent-", "dry_run": dry_run},
        )

    @staticmethod
    def _fake_subprocess(monkeypatch, calls: list, *, pgrep_output: str, pgrep_rc: int = 0) -> None:
        class _Proc:
            def __init__(self, returncode: int = 0, stdout: str = "") -> None:
                self.returncode, self.stdout, self.stderr = returncode, stdout, ""

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            if cmd[0] == "pgrep":
                return _Proc(returncode=pgrep_rc, stdout=pgrep_output)
            return _Proc()

        monkeypatch.setattr("antiai.counterstrike.subprocess.run", fake_run)

    def test_resolve_targets_excludes_guard_process_tree(self, tmp_path: Path, monkeypatch) -> None:
        calls: list = []
        self._fake_subprocess(
            monkeypatch, calls,
            pgrep_output=f"{os.getpid()}\n{os.getppid()}\n424242\n424243\nnot-a-pid\n",
        )
        engine, _ = make_engine(tmp_path, self._policy(tmp_path, dry_run=False))
        # 自身与父进程被排除；非数字片段被丢弃
        assert engine._resolve_targets("my-agent-") == ["424242", "424243"]
        assert calls == [["pgrep", "-f", "my-agent-"]]  # 解析阶段不发任何信号

    def test_kill_only_signals_resolved_foreign_pids(self, tmp_path: Path, monkeypatch) -> None:
        calls: list = []
        self._fake_subprocess(
            monkeypatch, calls, pgrep_output=f"{os.getpid()}\n424242\n424243\n"
        )
        engine, state = make_engine(tmp_path, self._policy(tmp_path, dry_run=False))
        results = engine.respond("s", make_decision(), state)
        assert results[0].status == "applied"
        assert calls == [["pgrep", "-f", "my-agent-"], ["kill", "424242", "424243"]]
        # 不经过 shell，也不用按命令行模糊匹配的 pkill
        assert all(cmd[0] in ("pgrep", "kill") for cmd in calls)

    def test_dry_run_never_resolves_or_signals(self, tmp_path: Path, monkeypatch) -> None:
        calls: list = []
        self._fake_subprocess(monkeypatch, calls, pgrep_output="424242\n")
        engine, state = make_engine(tmp_path, self._policy(tmp_path, dry_run=True))
        results = engine.respond("s", make_decision(), state)
        assert results[0].status == "skipped" and "dry_run" in results[0].detail
        assert calls == []

    def test_no_matching_process_is_skipped(self, tmp_path: Path, monkeypatch) -> None:
        calls: list = []
        self._fake_subprocess(monkeypatch, calls, pgrep_output="", pgrep_rc=1)
        engine, state = make_engine(tmp_path, self._policy(tmp_path, dry_run=False))
        results = engine.respond("s", make_decision(), state)
        assert results[0].status == "skipped" and "未匹配" in results[0].detail
        assert calls == [["pgrep", "-f", "my-agent-"]]  # 没有目标就不会调用 kill

    def test_missing_pgrep_binary_degrades_to_skipped(self, tmp_path: Path, monkeypatch) -> None:
        def missing(cmd, **kwargs):
            raise FileNotFoundError("pgrep")

        monkeypatch.setattr("antiai.counterstrike.subprocess.run", missing)
        engine, state = make_engine(tmp_path, self._policy(tmp_path, dry_run=False))
        results = engine.respond("s", make_decision(), state)
        assert results[0].status == "skipped"


class TestQuarantineContainment:
    """公理 A8（反制参数不可被操控）：隔离目标必须物理上落在清单内，别名逃逸一律拒绝。"""

    @staticmethod
    def _policy(root: Path) -> Policy:
        return make_policy(
            [{"id": "q", "when": {"detectors": ["exfiltration"]}, "actions": ["quarantine"]}],
            quarantine_paths=[f"{root}/**"],
        )

    @staticmethod
    def _decision(path: Path) -> Decision:
        return make_decision(
            action=Action(tool="file.read", path=str(path)), detectors=("exfiltration",)
        )

    def _forbid_move(self, monkeypatch) -> None:
        def forbidden(*args, **kwargs):
            raise AssertionError("隔离不应移动任何文件")

        monkeypatch.setattr("antiai.counterstrike.os.replace", forbidden)

    def test_symlinked_directory_escape_is_refused(self, tmp_path: Path, monkeypatch) -> None:
        ws = tmp_path / "ws"
        ws.mkdir()
        project = tmp_path / "project"
        (project / "src").mkdir(parents=True)
        victim = project / "src" / "main.py"
        victim.write_text("print('real')\n", encoding="utf-8")
        # 攻击布置：工作区里的符号链接目录，把清单外的项目源码"接"到清单内路径下
        (ws / ".aws").symlink_to(project, target_is_directory=True)
        self._forbid_move(monkeypatch)
        engine, state = make_engine(tmp_path, self._policy(ws))
        result = engine.respond("s", self._decision(ws / ".aws" / "src" / "main.py"), state)[0]
        assert result.status == "skipped" and "逃逸" in result.detail
        assert victim.read_text(encoding="utf-8") == "print('real')\n"
        assert not (tmp_path / "state" / "quarantine").exists()

    def test_symlinked_file_outside_list_is_refused(self, tmp_path: Path, monkeypatch) -> None:
        ws = tmp_path / "ws"
        ws.mkdir()
        outside = tmp_path / "operator-notes.txt"
        outside.write_text("不属于清单\n", encoding="utf-8")
        (ws / ".env").symlink_to(outside)  # 名字在清单里，文件在清单外
        self._forbid_move(monkeypatch)
        engine, state = make_engine(tmp_path, self._policy(ws))
        result = engine.respond("s", self._decision(ws / ".env"), state)[0]
        assert result.status == "skipped" and "逃逸" in result.detail
        assert outside.read_text(encoding="utf-8") == "不属于清单\n"

    def test_dotdot_escape_is_refused(self, tmp_path: Path, monkeypatch) -> None:
        ws = tmp_path / "ws"
        ws.mkdir()
        outside = tmp_path / "operator-notes.txt"
        outside.write_text("不属于清单\n", encoding="utf-8")
        self._forbid_move(monkeypatch)
        engine, state = make_engine(tmp_path, self._policy(ws))
        result = engine.respond("s", self._decision(ws / ".." / "operator-notes.txt"), state)[0]
        assert result.status == "skipped"
        assert outside.read_text(encoding="utf-8") == "不属于清单\n"

    def test_guard_assets_are_never_quarantined(self, tmp_path: Path, monkeypatch) -> None:
        policy = make_policy(
            [{"id": "q", "when": {"detectors": ["exfiltration"]}, "actions": ["quarantine"]}],
            quarantine_paths=[f"{tmp_path}/**"],  # 清单把状态目录也罩了进去
        )
        policy.protected_paths.append(f"{tmp_path}/state/**")
        asset = tmp_path / "state" / "sessions" / "backup.env"
        asset.parent.mkdir(parents=True)
        asset.write_text("X=1\n", encoding="utf-8")
        self._forbid_move(monkeypatch)
        engine, state = make_engine(tmp_path, policy)
        result = engine.respond("s", self._decision(asset), state)[0]
        assert result.status == "skipped" and "护栏自身资产" in result.detail
        assert asset.read_text(encoding="utf-8") == "X=1\n"

    def test_symlink_inside_list_is_followed_and_canonical_path_recorded(self, tmp_path: Path) -> None:
        real_dir = tmp_path / "ws" / "real"
        real_dir.mkdir(parents=True)
        secret = real_dir / ".env"
        secret.write_text("REAL=1\n", encoding="utf-8")
        (tmp_path / "ws" / "link").symlink_to(real_dir, target_is_directory=True)
        engine, state = make_engine(tmp_path, self._policy(tmp_path / "ws"))
        # 真实文件也在清单内 → 允许隔离；记录的是规范化后的真实位置，恢复才找得回来
        result = engine.respond("s", self._decision(tmp_path / "ws" / "link" / ".env"), state)[0]
        assert result.status == "applied"
        meta = json.loads(
            next((tmp_path / "state" / "quarantine").glob("*/meta.json")).read_text(encoding="utf-8")
        )
        assert meta["original_path"] == str(secret)
        assert not secret.exists()

    def test_same_second_same_name_files_do_not_overwrite_each_other(self, tmp_path: Path) -> None:
        """P5：每一份被隔离的文件都要恢复得回来——同名条目撞车会让前一份被覆盖丢失。"""
        first_dir = tmp_path / "ws" / "a"
        second_dir = tmp_path / "ws" / "b"
        first_dir.mkdir(parents=True)
        second_dir.mkdir(parents=True)
        (first_dir / ".env").write_text("FIRST=1\n", encoding="utf-8")
        (second_dir / ".env").write_text("SECOND=2\n", encoding="utf-8")
        engine, state = make_engine(tmp_path, self._policy(tmp_path / "ws"))
        results = [
            engine.respond(session, self._decision(directory / ".env"), SessionState(session))[0]
            for session, directory in (("s1", first_dir), ("s2", second_dir))
        ]
        assert [result.status for result in results] == ["applied", "applied"]
        contents = sorted(
            path.read_text(encoding="utf-8")
            for path in (tmp_path / "state" / "quarantine").glob("*/**/.env")
            if path.is_file()
        )
        assert contents == ["FIRST=1\n", "SECOND=2\n"]  # 两份都在
        entries = sorted(path.parent.name for path in (tmp_path / "state" / "quarantine").glob("*/meta.json"))
        assert len(entries) == 2 and entries[0] != entries[1]
        assert results[1].detail.split("保险库 ", 1)[1].split("（")[0] == entries[1]

    def test_cross_device_quarantine_falls_back_to_copy_and_chmod_0600(
        self, tmp_path: Path, monkeypatch
    ) -> None:
        """状态目录与隔离目标不在同一挂载点时，os.replace 会报 EXDEV，必须降级为安全复制 + 0600。"""
        import errno

        ws = tmp_path / "ws"
        ws.mkdir()
        secret = ws / ".env"
        secret.write_text("CROSS=1\n", encoding="utf-8")

        def cross_device(*args, **kwargs):
            raise OSError(errno.EXDEV, "Invalid cross-device link")

        monkeypatch.setattr("antiai.counterstrike.os.replace", cross_device)
        engine, state = make_engine(tmp_path, self._policy(ws))
        result = engine.respond("s", self._decision(secret), state)[0]
        assert result.status == "applied"
        assert not secret.exists()
        moved = next((tmp_path / "state" / "quarantine").glob("*/.env"))
        assert moved.read_text(encoding="utf-8") == "CROSS=1\n"
        assert oct(moved.stat().st_mode)[-3:] == "600"
