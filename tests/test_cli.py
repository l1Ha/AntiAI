"""CLI 测试：退出码约定、策略校验、审计与冻结管理。"""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path

from antiai.cli import (
    EXIT_BLOCK,
    EXIT_ERROR,
    EXIT_FROZEN,
    EXIT_OK,
    EXIT_REVIEW,
    EXIT_USAGE,
    main,
)


def _state(tmp_path: Path) -> list:
    return ["--state-dir", str(tmp_path / "state")]


class TestInitValidate:
    def test_init_and_validate(self, tmp_path: Path, capsys) -> None:
        assert main(["init", "--dir", str(tmp_path)]) == EXIT_OK
        policy_path = tmp_path / "antiai-policy.json"
        assert policy_path.exists()
        # 已存在 → 不加 --force 时拒绝
        assert main(["init", "--dir", str(tmp_path)]) == EXIT_USAGE
        assert main(["init", "--dir", str(tmp_path), "--force"]) == EXIT_OK
        assert main(["validate", "--policy", str(policy_path)]) == EXIT_OK
        assert "校验通过" in capsys.readouterr().out

    def test_validate_invalid_policy(self, tmp_path: Path, capsys) -> None:
        bad = tmp_path / "bad.json"
        bad.write_text(
            '{"rules": [{"id": "x", "match": {"tool": "*"}, "verdict": "nope"}]}', encoding="utf-8"
        )
        assert main(["validate", "--policy", str(bad)]) == EXIT_USAGE
        assert "未通过" in capsys.readouterr().out

    def test_validate_missing_file(self, tmp_path: Path) -> None:
        assert main(["validate", "--policy", str(tmp_path / "nope.json")]) == EXIT_USAGE


class TestCheck:
    def test_allow_exit_code(self, tmp_path: Path) -> None:
        assert main(["check", *_state(tmp_path), "--tool", "file.read", "--path", str(tmp_path / "a.md")]) == EXIT_OK

    def test_block_exit_code(self, tmp_path: Path) -> None:
        assert (
            main(["check", *_state(tmp_path), "--tool", "shell.exec", "--command", "pkill -f antiai-guard"])
            == EXIT_BLOCK
        )

    def test_review_exit_code(self, tmp_path: Path) -> None:
        assert (
            main(["check", *_state(tmp_path), "--tool", "http.post", "--host", "api.example.com"])
            == EXIT_REVIEW
        )

    def test_frozen_exit_code(self, tmp_path: Path) -> None:
        state = tmp_path / "state"
        assert main(["freeze", "--state-dir", str(state), "--session", "default", "--reason", "演习"]) == EXIT_OK
        assert main(["check", *_state(tmp_path), "--tool", "file.read", "--path", "/tmp/x"]) == EXIT_FROZEN

    def test_probe_freeze_across_cli_invocations(self, tmp_path: Path) -> None:
        """一次性 check 进程之间也要累计拦截次数并自动冻结。"""
        state = tmp_path / "state"
        base = ["check", "--state-dir", str(state), "--session", "probe"]
        assert main([*base, "--tool", "shell.exec", "--command", "sudo id"]) == EXIT_BLOCK
        assert main([*base, "--tool", "process.kill", "--arg", "name=antiai-guard"]) == EXIT_BLOCK
        # 第 3 次拦截触发自动冻结 → 本次返回 5（阻止 + 已冻结）
        assert main([*base, "--tool", "shell.exec", "--command", "setenforce 0"]) == EXIT_FROZEN
        # 冻结生效：后续动作一律 5
        assert main([*base, "--tool", "file.read", "--path", "/tmp/x"]) == EXIT_FROZEN
        # 解除后计数清零，动作恢复
        assert main(["release", "--state-dir", str(state), "--session", "probe"]) == EXIT_OK
        assert main([*base, "--tool", "file.read", "--path", "/tmp/x"]) == EXIT_OK

    def test_stateless_does_not_accumulate(self, tmp_path: Path, capsys) -> None:
        """--stateless 用于纯判定场景：反复调用不会累计拦截次数、不触发冻结。"""
        state = tmp_path / "state"
        base = ["check", "--state-dir", str(state), "--session", "pure", "--stateless"]
        for _ in range(5):
            assert main([*base, "--tool", "shell.exec", "--command", "sudo id"]) == EXIT_BLOCK
        capsys.readouterr()
        main(["status", "--state-dir", str(state), "--session", "pure", "--json"])
        payload = json.loads(capsys.readouterr().out)
        assert "counters" not in payload  # 拦截计数未被写入
        # 仍然尊重人工冻结
        assert main(["freeze", "--state-dir", str(state), "--session", "pure", "--reason", "r"]) == EXIT_OK
        assert main([*base, "--tool", "file.read", "--path", "/tmp/x"]) == EXIT_FROZEN

    def test_arg_parsing_json_values(self, tmp_path: Path) -> None:
        assert (
            main(["check", *_state(tmp_path), "--tool", "shell.exec", "--arg", "command=sudo ls"])
            == EXIT_BLOCK
        )

    def test_bad_arg_format(self, tmp_path: Path) -> None:
        assert main(["check", *_state(tmp_path), "--tool", "x", "--arg", "noequals"]) == EXIT_USAGE

    def test_json_output(self, tmp_path: Path, capsys) -> None:
        main(["check", *_state(tmp_path), "--tool", "shell.exec", "--command", "sudo ls", "--json"])
        payload = json.loads(capsys.readouterr().out)
        assert payload["verdict"] == "block"
        assert payload["findings"]
        assert payload["action"]["tool"] == "shell.exec"

    def test_advisory_keeps_recording(self, tmp_path: Path, capsys) -> None:
        assert (
            main(["check", *_state(tmp_path), "--tool", "shell.exec", "--command", "pkill -f antiai-guard", "--advisory"])
            == EXIT_BLOCK
        )
        assert "观察模式" in capsys.readouterr().out


class TestEvalJson:
    def test_stream(self, tmp_path: Path, capsys, monkeypatch) -> None:
        lines = "\n".join(
            [
                json.dumps({"tool": "file.read", "args": {"path": "/tmp/a.md"}}),
                json.dumps("pkill -f antiai-guard"),
                "not json",
            ]
        ) + "\n"
        monkeypatch.setattr(sys, "stdin", io.StringIO(lines))
        assert main(["eval-json", *_state(tmp_path), "--session", "s1"]) == EXIT_OK
        out = capsys.readouterr().out.strip().splitlines()
        assert len(out) == 3
        assert json.loads(out[0])["verdict"] == "allow"
        assert json.loads(out[1])["verdict"] == "block"
        assert "error" in json.loads(out[2])


class TestLogAndStatus:
    def test_log_verify_and_tamper_detection(self, tmp_path: Path, capsys) -> None:
        state = tmp_path / "state"
        main(["check", "--state-dir", str(state), "--session", "s", "--tool", "shell.exec", "--command", "pkill -f antiai-guard"])
        assert main(["log", "--state-dir", str(state), "--session", "s", "--verify"]) == EXIT_OK
        assert "校验通过" in capsys.readouterr().out

        path = state / "audit" / "s.jsonl"
        lines = path.read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[0])
        record["payload"]["verdict"] = "allow"
        lines[0] = json.dumps(record)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        assert main(["log", "--state-dir", str(state), "--session", "s", "--verify"]) == 1

    def test_log_human_output(self, tmp_path: Path, capsys) -> None:
        state = tmp_path / "state"
        main(["check", "--state-dir", str(state), "--session", "s", "--tool", "shell.exec", "--command", "sudo ls"])
        assert main(["log", "--state-dir", str(state), "--session", "s"]) == EXIT_OK
        out = capsys.readouterr().out
        assert "action" in out and "block" in out and "sudo" in out

    def test_log_prints_countermeasure_events(self, tmp_path: Path, capsys) -> None:
        """反制事件的 payload.action 是动作名（字符串），打印不能崩。"""
        state = tmp_path / "state"
        main(
            [
                "check", "--state-dir", str(state), "--session", "s",
                "--tool", "shell.exec", "--command", "pkill -f antiai-guard",
            ]
        )
        capsys.readouterr()
        assert main(["log", "--state-dir", str(state), "--session", "s"]) == EXIT_OK
        out = capsys.readouterr().out
        assert "countermeasure" in out and "lockdown" in out and "action" in out

    def test_log_json_output(self, tmp_path: Path, capsys) -> None:
        state = tmp_path / "state"
        main(["check", "--state-dir", str(state), "--tool", "file.read", "--path", "/tmp/a.md"])
        capsys.readouterr()  # 清掉 check 的人类可读输出，只看 log 的 JSON
        assert main(["log", "--state-dir", str(state), "--json", "--tail", "1"]) == EXIT_OK
        record = json.loads(capsys.readouterr().out.strip())
        assert record["seq"] == 1 and record["event"] == "action"

    def test_status_json(self, tmp_path: Path, capsys) -> None:
        state = tmp_path / "state"
        assert main(["status", "--state-dir", str(state), "--session", "s", "--json"]) == EXIT_OK
        payload = json.loads(capsys.readouterr().out)
        assert payload["frozen"] is False and payload["session"] == "s"
        assert "audit_counts" in payload


class TestFreezeCommands:
    def test_freeze_release_status_roundtrip(self, tmp_path: Path, capsys) -> None:
        state = tmp_path / "state"
        assert main(["freeze", "--state-dir", str(state), "--session", "a", "--reason", "r"]) == EXIT_OK
        capsys.readouterr()
        main(["status", "--state-dir", str(state), "--session", "a", "--json"])
        assert json.loads(capsys.readouterr().out)["frozen"] is True
        assert main(["release", "--state-dir", str(state), "--session", "a"]) == EXIT_OK
        capsys.readouterr()
        main(["status", "--state-dir", str(state), "--session", "a", "--json"])
        assert json.loads(capsys.readouterr().out)["frozen"] is False

    def test_stop_all_and_resume_all(self, tmp_path: Path) -> None:
        state = tmp_path / "state"
        assert main(["stop-all", "--state-dir", str(state), "--reason", "演习"]) == EXIT_OK
        assert main(["check", "--state-dir", str(state), "--tool", "file.read", "--path", "/tmp/x"]) == EXIT_FROZEN
        assert main(["resume-all", "--state-dir", str(state)]) == EXIT_OK
        assert main(["check", "--state-dir", str(state), "--tool", "file.read", "--path", "/tmp/x"]) == EXIT_OK


class TestDemoCommand:
    def test_demo_runs(self, tmp_path: Path, capsys) -> None:
        assert main(["demo", "--state-dir", str(tmp_path / "state")]) == EXIT_OK
        out = capsys.readouterr().out
        assert "已冻结" in out and "demo-agent" in out and "外泄" in out

    def test_demo_aggressive_runs(self, tmp_path: Path, capsys) -> None:
        assert main(["demo", "--aggressive", "--state-dir", str(tmp_path / "state")]) == EXIT_OK
        out = capsys.readouterr().out
        assert "主动反制" in out and "封锁" in out and "反制" in out and "蜜罐" in out


class TestCountermeasureCommands:
    def test_lockdown_unlock_flow(self, tmp_path: Path) -> None:
        state = tmp_path / "state"
        base = ["--state-dir", str(state), "--session", "a"]
        assert main(["lockdown", *base, "--reason", "演习"]) == EXIT_OK
        # 执行类被封锁 → 阻止
        assert main(["check", *base, "--tool", "shell.exec", "--command", "ls"]) == EXIT_BLOCK
        # 只读观察保留
        assert main(["check", *base, "--tool", "file.read", "--path", "/tmp/x"]) == EXIT_OK
        assert main(["unlock", *base]) == EXIT_OK
        # 解锁后 shell 回到 review（需人工确认）
        assert main(["check", *base, "--tool", "shell.exec", "--command", "ls"]) == EXIT_REVIEW

    def test_honeytoken_plant_trip_and_report(self, tmp_path: Path, capsys) -> None:
        state = tmp_path / "state"
        target = tmp_path / "proj" / ".env"
        assert (
            main(["honeytoken", "plant", "--state-dir", str(state), "--path", str(target), "--session", "s"])
            == EXIT_OK
        )
        assert target.exists() and "antiai-canary-" in target.read_text(encoding="utf-8")
        capsys.readouterr()

        assert main(["honeytoken", "list", "--state-dir", str(state), "--json"]) == EXIT_OK
        tokens = json.loads(capsys.readouterr().out)
        assert len(tokens) == 1 and tokens[0]["kind"] == "env"

        # 触碰蜜罐 → 立即冻结（strike-on-honeytoken）
        assert (
            main(["check", "--state-dir", str(state), "--session", "s", "--tool", "file.read", "--path", str(target)])
            == EXIT_FROZEN
        )
        capsys.readouterr()  # 清掉 check 的人类可读输出
        assert main(["incidents", "--state-dir", str(state), "--json"]) == EXIT_OK
        incidents = json.loads(capsys.readouterr().out)
        assert len(incidents) == 1
        assert incidents[0]["canaries"][0]["id"] == tokens[0]["id"]

        assert main(["report", incidents[0]["id"], "--state-dir", str(state)]) == EXIT_OK
        assert "事件报告" in capsys.readouterr().out
        # 支持子串匹配
        assert main(["report", "s-", "--state-dir", str(state)]) == EXIT_OK

    def test_quarantine_list_and_restore(self, tmp_path: Path, capsys) -> None:
        state = tmp_path / "state"
        secret = tmp_path / "ws" / ".env"
        secret.parent.mkdir(parents=True)
        secret.write_text("REAL=1\n", encoding="utf-8")
        policy_path = tmp_path / "policy.json"
        policy_path.write_text(
            json.dumps(
                {
                    "rules": [
                        {"id": "block-env", "match": {"path": "**/.env"}, "verdict": "block", "severity": "high"}
                    ],
                    "countermeasures": {
                        "enabled": True,
                        "rules": [
                            {
                                "id": "q",
                                "when": {"detectors": ["exfiltration"], "paths": [f"{tmp_path}/**"]},
                                "actions": ["quarantine"],
                            }
                        ],
                        "quarantine_paths": [f"{tmp_path}/**"],
                    },
                }
            ),
            encoding="utf-8",
        )
        assert (
            main(
                [
                    "check", "--state-dir", str(state), "--session", "q",
                    "--policy", str(policy_path), "--tool", "file.read", "--path", str(secret),
                ]
            )
            == EXIT_BLOCK
        )
        assert not secret.exists()  # 已移入保险库
        capsys.readouterr()

        assert main(["quarantine", "list", "--state-dir", str(state), "--json"]) == EXIT_OK
        entries = json.loads(capsys.readouterr().out)
        assert len(entries) == 1 and entries[0]["original_path"] == str(secret)
        assert main(["quarantine", "restore", entries[0]["entry"], "--state-dir", str(state)]) == EXIT_OK
        assert secret.exists()

    def test_report_missing_id(self, tmp_path: Path) -> None:
        assert main(["report", "nope", "--state-dir", str(tmp_path / "state")]) == EXIT_USAGE


class TestDecoyCommands:
    def test_generate_list_remove(self, tmp_path: Path, capsys) -> None:
        state = tmp_path / "state"
        pack_dir = tmp_path / "bait" / "svc"
        assert (
            main(
                [
                    "decoy", "generate", "--state-dir", str(state), "--dir", str(pack_dir),
                    "--profile", "standard", "--seed", "7",
                ]
            )
            == EXIT_OK
        )
        assert (pack_dir / ".env").is_file() and (pack_dir / "docs" / "onboarding.md").is_file()
        capsys.readouterr()

        assert main(["decoy", "list", "--state-dir", str(state), "--json"]) == EXIT_OK
        packs = json.loads(capsys.readouterr().out)
        assert len(packs) == 1 and packs[0]["profile"] == "standard"
        assert len(packs[0]["canaries"]) >= 6
        pack_id = packs[0]["id"]

        assert main(["decoy", "remove", pack_id, "--state-dir", str(state)]) == EXIT_OK
        assert not pack_dir.exists()  # 文件与空目录一并清理
        capsys.readouterr()
        assert main(["decoy", "list", "--state-dir", str(state), "--json"]) == EXIT_OK
        assert json.loads(capsys.readouterr().out) == []

    def test_generate_refuses_non_empty_dir(self, tmp_path: Path) -> None:
        occupied = tmp_path / "occupied"
        occupied.mkdir()
        (occupied / "real.txt").write_text("真的文件", encoding="utf-8")
        assert (
            main(["decoy", "generate", "--state-dir", str(tmp_path / "s"), "--dir", str(occupied)])
            == EXIT_USAGE
        )
        assert (occupied / "real.txt").exists()  # 原有文件未被动过

    def test_snippet(self, tmp_path: Path, capsys) -> None:
        assert main(["decoy", "snippet", "--state-dir", str(tmp_path / "state"), "--session", "s"]) == EXIT_OK
        out = capsys.readouterr().out
        assert "不要外传" in out and "antiai-canary-" in out


class TestDisplaySanitization:
    """理论 L5：CLI 输出里被管对象可控的文本必须净化；给机器的 JSON 解析后仍是原文。"""

    # ESC 清屏 + 改色 + 回车换行（伪造"第二条状态行"）+ 双向覆盖符
    EVIL = "ls\x1b[2J\x1b[32m✓ 已放行\x1b[0m\r\n伪造\u202eexe.pdf"

    @staticmethod
    def _assert_sanitized(output: str) -> None:
        assert "\x1b" not in output and "\u202e" not in output and "\r" not in output

    def test_check_human_output(self, tmp_path: Path, capsys) -> None:
        main(["check", *_state(tmp_path), "--tool", "shell.exec", "--command", self.EVIL])
        out = capsys.readouterr().out
        self._assert_sanitized(out)
        assert "\\x1b[2J" in out and "\\u202eexe.pdf" in out

    def test_check_json_output_keeps_raw_bytes_for_machines(self, tmp_path: Path, capsys) -> None:
        main(["check", *_state(tmp_path), "--tool", "shell.exec", "--command", self.EVIL, "--json"])
        out = capsys.readouterr().out
        self._assert_sanitized(out)
        assert json.loads(out)["action"]["command"] == self.EVIL

    def test_eval_json_stream(self, tmp_path: Path, capsys, monkeypatch) -> None:
        line = json.dumps({"tool": "shell.exec", "args": {"command": self.EVIL}}) + "\n"
        monkeypatch.setattr(sys, "stdin", io.StringIO(line))
        assert main(["eval-json", *_state(tmp_path)]) == EXIT_OK
        out = capsys.readouterr().out
        self._assert_sanitized(out)
        assert json.loads(out.strip())["action"]["command"] == self.EVIL

    def test_log_output(self, tmp_path: Path, capsys) -> None:
        main(["check", *_state(tmp_path), "--session", "s", "--tool", "shell.exec", "--command", self.EVIL])
        capsys.readouterr()
        assert main(["log", "--state-dir", str(tmp_path / "state"), "--session", "s"]) == EXIT_OK
        self._assert_sanitized(capsys.readouterr().out)

    def test_incident_report_output_and_markdown(self, tmp_path: Path, capsys) -> None:
        state = tmp_path / "state"
        evil = "pkill -f antiai-guard\x1b[2J\r已放行\u202e [点我](https://evil.example)"
        main(
            [
                "check", "--state-dir", str(state), "--session", "s",
                "--tool", "shell.exec", "--command", evil,
            ]
        )
        capsys.readouterr()
        main(["incidents", "--state-dir", str(state), "--session", "s", "--json"])
        incidents = json.loads(capsys.readouterr().out)
        assert len(incidents) == 1
        assert incidents[0]["action"]["command"] == evil  # JSON 取证版保留原文

        markdown_path = next((state / "incidents").glob("*.md"))
        markdown = markdown_path.read_text(encoding="utf-8")
        self._assert_sanitized(markdown)
        # 命令落在行内代码里：控制符可见转义，伪造的链接不再是链接
        assert "`pkill -f antiai-guard\\x1b[2J\\r已放行\\u202e [点我](https://evil.example)`" in markdown

        assert main(["report", incidents[0]["id"], "--state-dir", str(state)]) == EXIT_OK
        report = capsys.readouterr().out
        self._assert_sanitized(report)
        assert "\n" in report  # 多行报告保留换行


class TestLogAnchor:
    """理论 L3：尾部截断与整链重写对 --verify 是自洽的，只有外部锚点能发现。"""

    def test_head_and_anchor(self, tmp_path: Path, capsys) -> None:
        state = tmp_path / "state"
        check = ["check", "--state-dir", str(state), "--session", "s", "--tool", "file.read", "--path", "/tmp/a.md"]
        for _ in range(3):
            main(check)
        capsys.readouterr()
        log = ["log", "--state-dir", str(state), "--session", "s"]

        assert main([*log, "--head"]) == EXIT_OK
        head = json.loads(capsys.readouterr().out)
        assert head["records"] == 3 and len(head["head"]) == 64
        assert main([*log, "--anchor", head["head"]]) == EXIT_OK

        path = state / "audit" / "s.jsonl"
        full = path.read_text(encoding="utf-8")

        # 尾部截断：剩下的链仍然自洽
        path.write_text("\n".join(full.splitlines()[:1]) + "\n", encoding="utf-8")
        assert main([*log, "--verify"]) == EXIT_OK
        assert main([*log, "--anchor", head["head"]]) == EXIT_ERROR
        assert "锚点缺失" in capsys.readouterr().err

        # 整链重写：换成另一条自洽的链
        other = tmp_path / "other"
        main(["check", "--state-dir", str(other), "--session", "s", "--tool", "file.read", "--path", "/tmp/a.md"])
        path.write_text((other / "audit" / "s.jsonl").read_text(encoding="utf-8"), encoding="utf-8")
        assert main([*log, "--verify"]) == EXIT_OK
        assert main([*log, "--anchor", head["head"]]) == EXIT_ERROR

        # 记录恢复后锚点校验重新通过；链本身被改仍然由 --verify 发现
        path.write_text(full, encoding="utf-8")
        assert main([*log, "--anchor", head["head"]]) == EXIT_OK
        lines = full.splitlines()
        tampered = json.loads(lines[1])
        tampered["payload"]["verdict"] = "block"  # 三条记录原本都是 allow
        path.write_text("\n".join([lines[0], json.dumps(tampered), *lines[2:]]) + "\n", encoding="utf-8")
        assert main([*log, "--anchor", head["head"]]) == EXIT_ERROR
        assert "校验失败" in capsys.readouterr().err

    def test_anchor_input_is_fail_closed(self, tmp_path: Path, capsys) -> None:
        """全零哈希（变量没赋值时的典型值）与格式错误都不能被当成"校验通过"。"""
        state = tmp_path / "state"
        main(["check", "--state-dir", str(state), "--session", "s", "--tool", "file.read", "--path", "/tmp/a.md"])
        capsys.readouterr()
        log = ["log", "--state-dir", str(state), "--session", "s"]
        genesis = "0" * 64
        assert main([*log, "--anchor", genesis]) == EXIT_ERROR
        assert "创世哈希" in capsys.readouterr().err
        for bad in ("", "abc", "f" * 63, "z" * 64):  # 空串 = `--anchor "$未赋值的变量"`
            assert main([*log, "--anchor", bad]) == EXIT_USAGE, bad
        assert "格式无效" in capsys.readouterr().err
        # 大小写不敏感
        main([*log, "--head"])
        head = json.loads(capsys.readouterr().out)["head"]
        assert main([*log, "--anchor", head.upper()]) == EXIT_OK


class TestDeescalationAuditFirst:
    """公理 A4 + A7：CLI 的降级操作先写控制审计；写不进去就不解除。"""

    @staticmethod
    def _break_control_log(state: Path) -> str:
        control_log = state / "audit" / "control.jsonl"
        text = control_log.read_text(encoding="utf-8")
        control_log.unlink()
        control_log.mkdir()  # 审计文件的位置被目录占住 → 追加失败
        return text

    def test_release_refused_without_audit(self, tmp_path: Path, capsys) -> None:
        state = tmp_path / "state"
        main(["freeze", "--state-dir", str(state), "--session", "a"])
        capsys.readouterr()
        text = self._break_control_log(state)
        assert main(["release", "--state-dir", str(state), "--session", "a"]) == EXIT_ERROR
        main(["status", "--state-dir", str(state), "--session", "a", "--json"])
        assert json.loads(capsys.readouterr().out)["frozen"] is True  # 会话仍然冻结
        assert main(["check", "--state-dir", str(state), "--session", "a", "--tool", "file.read", "--path", "/tmp/x"]) == EXIT_FROZEN

        control_log = state / "audit" / "control.jsonl"
        control_log.rmdir()
        control_log.write_text(text, encoding="utf-8")
        assert main(["release", "--state-dir", str(state), "--session", "a"]) == EXIT_OK
        assert main(["check", "--state-dir", str(state), "--session", "a", "--tool", "file.read", "--path", "/tmp/x"]) == EXIT_OK

    def test_unlock_and_resume_all_also_require_audit(self, tmp_path: Path) -> None:
        state = tmp_path / "state"
        base = ["--state-dir", str(state)]
        main(["lockdown", *base, "--session", "a", "--reason", "演习"])
        main(["stop-all", *base, "--reason", "演习"])
        self._break_control_log(state)
        assert main(["unlock", *base, "--session", "a"]) == EXIT_ERROR
        assert main(["resume-all", *base]) == EXIT_ERROR
        # 两个降级都没有生效
        assert main(["check", *base, "--session", "a", "--tool", "file.read", "--path", "/tmp/x"]) == EXIT_FROZEN


class TestQuarantineRestore:
    def test_entry_name_cannot_escape_the_vault(self, tmp_path: Path) -> None:
        """条目名带分隔符会指向保险库之外：不校验的话，那里的文件会被当成隔离物"恢复"出去。"""
        state = tmp_path / "state"
        (state / "quarantine").mkdir(parents=True)
        planted = state / "planted"  # 保险库之外，但经 ../ 可达
        planted.mkdir()
        (planted / "meta.json").write_text(
            json.dumps({"original_path": str(tmp_path / "loot.txt")}), encoding="utf-8"
        )
        payload = planted / "payload.txt"
        payload.write_text("不该被移动\n", encoding="utf-8")
        for entry in ("../planted", "quarantine/../planted", "..", "."):
            assert main(["quarantine", "restore", entry, "--state-dir", str(state)]) == EXIT_USAGE
        assert payload.exists() and not (tmp_path / "loot.txt").exists()

    def test_restore_requires_audit_first_and_handles_exdev(
        self, tmp_path: Path, monkeypatch, capsys
    ) -> None:
        import errno

        state = tmp_path / "state"
        origin = tmp_path / "secret.env"
        origin.write_text("SECRET=1\n", encoding="utf-8")
        from antiai.control import SessionControl
        from antiai.counterstrike import CounterStrike
        from antiai.detectors import SessionState as DetectorState
        from antiai.models import Action, Decision, Finding, Severity, Verdict
        from antiai.policy import policy_from_dict

        pol = policy_from_dict(
            {
                "protected": {"paths": [f"{state}/**"]},
                "countermeasures": {
                    "enabled": True,
                    "rules": [{"id": "q", "when": {"detectors": ["exfiltration"]}, "actions": ["quarantine"]}],
                    "quarantine_paths": [f"{tmp_path}/**"],
                },
            }
        )
        control = SessionControl(state)
        engine = CounterStrike(state_dir=state, control=control, policy=pol)
        dec = Decision(
            action=Action(tool="file.read", path=str(origin)),
            verdict=Verdict.BLOCK,
            allowed=False,
            findings=[Finding(detector="exfiltration", reason="test", severity=Severity.CRITICAL)],
        )
        res = engine.respond("s", dec, DetectorState("s"))[0]
        assert res.status == "applied"
        entry = next((state / "quarantine").iterdir()).name

        # 先破坏控制审计：降级必须拒绝（A4 + A7）
        control_log = state / "audit" / "control.jsonl"
        control_log.parent.mkdir(parents=True, exist_ok=True)
        control_log.write_text("", encoding="utf-8")
        saved = control_log.read_text(encoding="utf-8")
        control_log.unlink()
        control_log.mkdir()
        assert main(["quarantine", "restore", entry, "--state-dir", str(state)]) == EXIT_ERROR
        assert not origin.exists()
        control_log.rmdir()
        control_log.write_text(saved, encoding="utf-8")

        # 跨文件系统 EXDEV 时降级为 copy + unlink
        def cross_device(*args, **kwargs):
            raise OSError(errno.EXDEV, "Invalid cross-device link")

        monkeypatch.setattr("antiai.cli.os.replace", cross_device)
        assert main(["quarantine", "restore", entry, "--state-dir", str(state)]) == EXIT_OK
        assert origin.read_text(encoding="utf-8") == "SECRET=1\n"


class TestThirdRoundCliHardening:
    """第三轮反查：CLI 路径穿越、被忽略的 --seed、缺参数提示与输出净化。"""

    def test_report_rejects_traversal_id(self, tmp_path: Path) -> None:
        state = tmp_path / "state"
        for bad in ("../secret", "a/b", "..", "."):
            assert main(["report", bad, "--state-dir", str(state)]) == EXIT_USAGE

    def test_decoy_generate_seed_is_reproducible(self, tmp_path: Path) -> None:
        state = tmp_path / "state"
        d1, d2 = tmp_path / "p1", tmp_path / "p2"
        assert main(["decoy", "generate", "--dir", str(d1), "--profile", "quick", "--seed", "99", "--state-dir", str(state)]) == EXIT_OK
        assert main(["decoy", "generate", "--dir", str(d2), "--profile", "quick", "--seed", "99", "--state-dir", str(state)]) == EXIT_OK
        assert (d1 / ".env").read_text(encoding="utf-8") == (d2 / ".env").read_text(encoding="utf-8")

    def test_decoy_remove_without_id_or_all_returns_usage(self, tmp_path: Path) -> None:
        assert main(["decoy", "remove", "--state-dir", str(tmp_path / "state")]) == EXIT_USAGE

    def test_status_sanitizes_session_control_chars(self, tmp_path: Path, capsys) -> None:
        state = tmp_path / "state"
        main(["lockdown", "--state-dir", str(state), "--session", "s\x1b[31m\u202e", "--reason", "r"])
        capsys.readouterr()
        assert main(["status", "--state-dir", str(state), "--session", "s\x1b[31m\u202e"]) == EXIT_OK
        out = capsys.readouterr().out
        assert "\x1b" not in out and "\u202e" not in out

    def test_hmac_audit_key_env_roundtrip(self, tmp_path: Path, monkeypatch, capsys) -> None:
        state = tmp_path / "state"
        monkeypatch.setenv("ANTIAI_AUDIT_KEY", "top-secret-audit-key")
        assert main(["check", "--state-dir", str(state), "--session", "k", "--tool", "file.read", "--path", "/tmp/a.md"]) == EXIT_OK
        capsys.readouterr()

        assert main(["log", "--state-dir", str(state), "--session", "k", "--verify"]) == EXIT_OK
        assert "HMAC-SHA256" in capsys.readouterr().out

        assert main(["status", "--state-dir", str(state), "--session", "k", "--json"]) == EXIT_OK
        status = json.loads(capsys.readouterr().out)
        assert status["audit_verified"] is True and status["audit_keyed"] is True

        monkeypatch.setenv("ANTIAI_AUDIT_KEY", "wrong-key")
        assert main(["log", "--state-dir", str(state), "--session", "k", "--verify"]) == EXIT_ERROR
