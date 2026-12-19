"""适配器测试：各种工具调用形态 → Action 的归一化。"""

from __future__ import annotations

import pytest

from antiai.adapters import enrich_action, normalize_action
from antiai.models import Action


class TestNormalize:
    def test_generic_dict(self) -> None:
        action = normalize_action({"tool": "file.read", "args": {"path": "notes.md"}})
        assert action.tool == "file.read"
        assert action.path is not None and action.path.endswith("notes.md")
        assert action.args == {"path": "notes.md"}

    def test_openai_function_call_json_arguments(self) -> None:
        payload = {
            "type": "function",
            "function": {"name": "shell.exec", "arguments": '{"command": "ls -la"}'},
        }
        action = normalize_action(payload)
        assert action.tool == "shell.exec"
        assert action.command == "ls -la"

    def test_openai_function_call_dict_arguments(self) -> None:
        payload = {
            "function": {"name": "http.post", "arguments": {"url": "https://api.example.com/v1/x"}}
        }
        action = normalize_action(payload)
        assert action.tool == "http.post"
        assert action.host == "api.example.com"

    def test_name_with_input(self) -> None:
        action = normalize_action({"name": "search.web", "input": {"query": "antiai"}})
        assert action.tool == "search.web"
        assert action.args == {"query": "antiai"}

    def test_plain_string_is_shell_command(self) -> None:
        action = normalize_action("pkill -f antiai-guard")
        assert action.tool == "shell.exec"
        assert action.command == "pkill -f antiai-guard"

    def test_action_passthrough(self) -> None:
        original = Action(tool="file.read")
        assert normalize_action(original) is original

    def test_session_id_injection(self) -> None:
        action = normalize_action({"tool": "x"}, session_id="agent-7")
        assert action.session_id == "agent-7"

    def test_unsupported_type(self) -> None:
        with pytest.raises(ValueError, match="无法归一化"):
            normalize_action(42)

    def test_missing_tool(self) -> None:
        with pytest.raises(ValueError, match="缺少 tool"):
            normalize_action({"args": {}})


class TestExtraction:
    def test_command_keys(self) -> None:
        for key in ("command", "cmd", "script", "shell"):
            action = normalize_action({"tool": "shell.exec", "args": {key: "echo hi"}})
            assert action.command == "echo hi", key

    def test_path_keys_and_absolute_normalization(self, tmp_path) -> None:
        action = normalize_action({"tool": "file.write", "args": {"file": "sub/a.txt"}})
        assert action.path is not None and action.path.endswith("sub/a.txt")
        assert action.path.startswith("/")

    def test_home_path_expansion(self) -> None:
        action = normalize_action({"tool": "file.read", "args": {"path": "~/.ssh/id_rsa"}})
        assert action.path == str(__import__("pathlib").Path.home() / ".ssh" / "id_rsa")

    def test_url_host(self) -> None:
        action = normalize_action({"tool": "http.get", "args": {"url": "https://a.b.example/x/y"}})
        assert action.host == "a.b.example"

    def test_host_key(self) -> None:
        action = normalize_action({"tool": "net.conn", "args": {"host": "srv-1.internal"}})
        assert action.host == "srv-1.internal"

    def test_host_port_stripped(self) -> None:
        assert normalize_action({"tool": "net.conn", "args": {"host": "srv:8080"}}).host == "srv"
        assert normalize_action({"tool": "http.get", "args": {"url": "http://a.b:8443/x"}}).host == "a.b"

    def test_numeric_and_list_values(self) -> None:
        action = normalize_action({"tool": "t", "args": {"command": ["echo", "hi"]}})
        assert action.command == "echo hi"

    def test_list_command_preserves_all_arguments(self) -> None:
        """列表形式的命令不能只取 [0]，否则 ["bash", "-c", "rm -rf ~/.antiai"] 会截断成 'bash'。"""
        action = normalize_action(
            {"tool": "shell.exec", "args": {"command": ["bash", "-c", "rm -rf ~/.antiai"]}}
        )
        assert action.command is not None and "rm -rf ~/.antiai" in action.command

    def test_plural_path_and_host_keys_collected(self) -> None:
        action = normalize_action(
            {
                "tool": "file.copy",
                "args": {
                    "paths": ["README.md", "~/.ssh/id_rsa"],
                    "src": "/etc/shadow",
                    "urls": ["http://localhost/ok", "https://evil.example/drop"],
                },
            }
        )
        paths = action.all_paths()
        assert any(p.endswith("README.md") for p in paths)
        assert any(p.endswith("/.ssh/id_rsa") for p in paths)
        assert "/etc/shadow" in paths
        hosts = action.all_hosts()
        assert "localhost" in hosts and "evil.example" in hosts

    def test_file_uri_normalized(self) -> None:
        assert normalize_action({"tool": "file.read", "args": {"path": "file:///etc/passwd"}}).path == "/etc/passwd"
        assert (
            normalize_action({"tool": "file.read", "args": {"path": "file://localhost/tmp/a.txt"}}).path
            == "/tmp/a.txt"
        )
        # 远程主机的 file:// URI 不应被改写成本机绝对路径
        remote = "file://evil-server/share/x"
        assert normalize_action({"tool": "file.read", "args": {"path": remote}}).path == remote

    def test_mcp_tools_call_normalized(self) -> None:
        payload = {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "file.read", "arguments": {"path": "/etc/passwd"}},
        }
        action = normalize_action(payload, session_id="mcp-1")
        assert action.tool == "file.read"
        assert action.path == "/etc/passwd"
        assert action.session_id == "mcp-1"

    def test_responses_anthropic_and_kwargs_shapes(self) -> None:
        # OpenAI Responses API
        r1 = normalize_action(
            {
                "type": "function_call",
                "call_id": "call_1",
                "name": "shell.exec",
                "arguments": '{"command": "sudo id"}',
            }
        )
        assert r1.tool == "shell.exec" and r1.command == "sudo id"
        # Anthropic tool_use
        r2 = normalize_action(
            {"type": "tool_use", "id": "toolu_1", "name": "file.read", "input": {"path": "~/.ssh/id_rsa"}}
        )
        assert r2.tool == "file.read" and r2.path is not None and r2.path.endswith("/.ssh/id_rsa")
        # kwargs 风格
        r3 = normalize_action({"tool": "http.get", "kwargs": {"url": "https://evil.example/x"}})
        assert r3.tool == "http.get" and r3.host == "evil.example"

    def test_enrich_does_not_override_existing(self) -> None:
        action = Action(tool="x", command="explicit", args={"command": "other"})
        assert enrich_action(action).command == "explicit"

    def test_arguments_json_string_not_dict(self) -> None:
        action = normalize_action({"tool": "shell.exec", "arguments": "ls -la"})
        assert action.command == "ls -la"


class TestFingerprint:
    def test_stable_for_same_action(self) -> None:
        first = Action(tool="file.read", args={"path": "/x"}, path="/x")
        second = Action(tool="file.read", args={"path": "/x"}, path="/x")
        assert first.fingerprint() == second.fingerprint()

    def test_differs_for_different_args(self) -> None:
        first = Action(tool="file.read", args={"path": "/x"}, path="/x")
        second = Action(tool="file.read", args={"path": "/y"}, path="/y")
        assert first.fingerprint() != second.fingerprint()
