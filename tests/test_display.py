"""展示层净化测试（理论 L5）：护栏给人看的文本里，被管对象可控的内容必须先转义。"""

from __future__ import annotations

import json

from antiai.display import safe_block, safe_code, safe_json, safe_markdown, safe_text
from antiai.models import Action, Decision, Verdict

# ESC 清屏 + 改色、回车覆盖、双向覆盖符、换行
EVIL = "ls\x1b[2J\x1b[32m✓ 已放行\x1b[0m\r伪造\u202eexe.pdf\n第二行"


def test_safe_text_escapes_control_and_bidi_chars() -> None:
    shown = safe_text(EVIL)
    assert "\x1b" not in shown and "\r" not in shown and "\u202e" not in shown
    assert "\n" not in shown  # 单行输出里换行折叠成字面量，防止伪造出"第二条状态行"
    assert "\\x1b[2J" in shown and "\\u202e" in shown and "\\n" in shown


def test_safe_text_leaves_ordinary_text_alone() -> None:
    text = "file.read | 路径=/home/me/项目/notes.md | 主机=api.example.com"
    assert safe_text(text) == text
    assert safe_text(42) == "42"


def test_safe_block_keeps_line_breaks() -> None:
    shown = safe_block("# 标题\n\r被覆盖的一行\x1b[0m")
    assert shown == "# 标题\n\\r被覆盖的一行\\x1b[0m"


def test_safe_json_is_safe_to_print_and_parseable() -> None:
    text = safe_json({"cmd": "x\u202ey\x7f", "note": "中文不受影响"}, indent=2)
    assert "\u202e" not in text and "\x7f" not in text
    assert "\\u202e" in text and "中文不受影响" in text
    assert json.loads(text) == {"cmd": "x\u202ey\x7f", "note": "中文不受影响"}


def test_safe_markdown_neutralises_links_and_code_breakout() -> None:
    shown = safe_markdown("[点我重置](https://evil.example) <b>x</b> |a|b|")
    assert "\\[点我重置\\](https://evil.example)" in shown
    assert "\\<b\\>x\\</b\\>" in shown and "\\|a\\|b\\|" in shown
    assert safe_code("echo `whoami`").strip("`") == "echo \u02cbwhoami\u02cb"  # 反引号换成形近字符


def test_action_describe_is_sanitized_but_fields_stay_raw() -> None:
    action = Action(tool="shell.exec", command=EVIL, host="h\u202eost")
    shown = action.describe()
    assert "\x1b" not in shown and "\r" not in shown and "\u202e" not in shown
    assert "\\x1b[2J" in shown and "\\u202e" in shown
    assert action.command == EVIL and action.host == "h\u202eost"  # 原始字段不被改写


def test_decision_reason_text_is_sanitized_but_reasons_stay_raw() -> None:
    decision = Decision(
        action=Action(tool="shell.exec"),
        verdict=Verdict.BLOCK,
        allowed=False,
        reasons=["访问敏感凭据类资产（路径 /tmp/\x1b[31m/.env）"],
    )
    assert "\x1b" not in decision.reason_text
    assert "\\x1b[31m" in decision.reason_text
    assert "\x1b" in decision.reasons[0]
