"""示例脚本必须真的能跑。

起因：README 把 ``examples/quickstart.py`` 标为"最小接入"的可运行示例，但它从 v0.2.0
（反制默认开启）起就一直以 SessionFrozen 崩溃，直到 v0.5.0 才被发现——文档说"可运行"
不等于可运行，这里让 CI 每次都实际执行一遍。
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
# (脚本, 额外参数, 输出中必须出现的内容)
EXAMPLES = [
    ("quickstart.py", [], "受管 Shell"),
    ("agent_integration.py", [], "已阻止"),
    ("demo_agent.py", [], None),
    ("demo_agent.py", ["--aggressive"], None),
    ("aggressive_setup.py", [], None),
    ("decoy_showcase.py", [], None),
]


@pytest.mark.parametrize("name, extra, expected", EXAMPLES, ids=[name + " " + " ".join(a) for name, a, _ in EXAMPLES])
def test_example_runs_cleanly(name: str, extra: list, expected) -> None:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "examples" / name), *extra],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=str(ROOT),
        check=False,
    )
    assert proc.returncode == 0, f"exit={proc.returncode}\n{proc.stderr[-1500:]}"
    assert "Traceback" not in proc.stderr
    if expected:
        assert expected in proc.stdout
