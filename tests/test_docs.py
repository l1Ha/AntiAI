"""文档一致性：文档里引用的测试名必须真实存在。

起因：v0.4.0 的 THEORY.md 与 CHANGELOG 引用了 ``TestTerminateMinimization``，但那个测试
并没有写——文档声称的"已验证"无从对证。这里把"引用即可对证"固化成检查。
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DOCS = ["THEORY.md", "README.md", "ARCHITECTURE.md", "CHANGELOG.md"]
_REF_RE = re.compile(r"`((?:Test|test_)\w+)`")
_DEF_RE = re.compile(r"^\s*(?:class|def)\s+(\w+)", re.MULTILINE)


def _defined_test_names() -> set:
    names: set = set()
    for path in (ROOT / "tests").glob("test_*.py"):
        names.update(_DEF_RE.findall(path.read_text(encoding="utf-8")))
    return names


@pytest.mark.parametrize("doc", DOCS)
def test_every_referenced_test_exists(doc: str) -> None:
    referenced = set(_REF_RE.findall((ROOT / doc).read_text(encoding="utf-8")))
    missing = sorted(referenced - _defined_test_names())
    assert not missing, f"{doc} 引用了不存在的测试：{missing}"
