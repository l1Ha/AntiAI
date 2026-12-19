"""审计日志测试：哈希链、篡改检测、聚合计数。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from antiai.audit import GENESIS_HASH, AuditLog
from antiai.errors import AuditError


def test_append_read_verify(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit" / "s.jsonl")
    log.append("action", session="s", payload={"verdict": "allow"})
    log.append("action", session="s", payload={"verdict": "block"})
    records = log.read()
    assert [record["seq"] for record in records] == [1, 2]
    assert records[1]["prev"] == records[0]["hash"]
    assert records[0]["prev"] == "0" * 64
    ok, bad_seq = log.verify()
    assert ok and bad_seq is None


def test_empty_log(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "none.jsonl")
    assert log.read() == []
    assert log.verify() == (True, None)
    assert log.tail(5) == []


def test_counts(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "s.jsonl")
    log.append("action", payload={"verdict": "allow"})
    log.append("action", payload={"verdict": "block"})
    log.append("freeze", payload={"reason": "x"})
    counts = log.counts()
    assert counts["events"] == {"action": 2, "freeze": 1}
    assert counts["verdicts"] == {"allow": 1, "block": 1}


def test_modified_record_detected(tmp_path: Path) -> None:
    path = tmp_path / "s.jsonl"
    log = AuditLog(path)
    for index in range(3):
        log.append("action", payload={"index": index})
    lines = path.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[1])
    record["payload"]["index"] = 999
    lines[1] = json.dumps(record)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok, bad_seq = log.verify()
    assert not ok and bad_seq == 2


def test_deleted_record_detected(tmp_path: Path) -> None:
    path = tmp_path / "s.jsonl"
    log = AuditLog(path)
    for index in range(3):
        log.append("action", payload={"index": index})
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join([lines[0], lines[2]]) + "\n", encoding="utf-8")
    ok, bad_seq = AuditLog(path).verify()
    assert not ok and bad_seq == 2


def test_reordered_records_detected(tmp_path: Path) -> None:
    path = tmp_path / "s.jsonl"
    log = AuditLog(path)
    for index in range(3):
        log.append("action", payload={"index": index})
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join([lines[1], lines[0], lines[2]]) + "\n", encoding="utf-8")
    ok, _ = AuditLog(path).verify()
    assert not ok


def test_garbage_line_detected(tmp_path: Path) -> None:
    path = tmp_path / "s.jsonl"
    log = AuditLog(path)
    log.append("action")
    with path.open("a", encoding="utf-8") as handle:
        handle.write("not json\n")
    ok, bad_seq = log.verify()
    assert not ok and bad_seq == 2


def test_read_strict_raises_on_garbage(tmp_path: Path) -> None:
    path = tmp_path / "s.jsonl"
    path.write_text("not json\n", encoding="utf-8")
    with pytest.raises(AuditError, match="损坏"):
        AuditLog(path).read()


def test_second_instance_continues_chain(tmp_path: Path) -> None:
    path = tmp_path / "s.jsonl"
    first = AuditLog(path)
    first.append("a1", payload={"v": 1})
    second = AuditLog(path)  # 模拟另一个进程继续追加
    second.append("a2", payload={"v": 2})
    records = AuditLog(path).read()
    assert len(records) == 2
    assert records[1]["prev"] == records[0]["hash"]
    ok, _ = AuditLog(path).verify()
    assert ok


def test_tail(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "s.jsonl")
    for index in range(5):
        log.append("action", payload={"index": index})
    tail = log.tail(2)
    assert [record["payload"]["index"] for record in tail] == [3, 4]


def test_head_and_anchor(tmp_path: Path) -> None:
    """理论 L3：链头可导出为锚点；锚点不在链里 = 锚点之后被截断，或整链被重写。"""
    log = AuditLog(tmp_path / "s.jsonl")
    assert log.head() == {"path": str(tmp_path / "s.jsonl"), "records": 0, "head": GENESIS_HASH}
    log.append("action", payload={"verdict": "allow"})
    log.append("action", payload={"verdict": "block"})
    head = log.head()
    assert head["records"] == 2 and head["head"] == log.read()[-1]["hash"]
    assert log.contains_hash(head["head"]) is True
    assert log.contains_hash("f" * 64) is False
    # 创世哈希不是任何记录的哈希：锚定空链证明不了其后记录的真实性，不能算通过
    assert log.contains_hash(GENESIS_HASH) is False

    # 截断掉最后一条：链自洽，但锚点不见了
    path = tmp_path / "s.jsonl"
    path.write_text(path.read_text(encoding="utf-8").splitlines()[0] + "\n", encoding="utf-8")
    assert AuditLog(path).verify()[0] is True
    assert AuditLog(path).contains_hash(head["head"]) is False


def test_hmac_keyed_chain_resists_keyless_rewrite(tmp_path: Path) -> None:
    """理论 L3：启用 HMAC 密钥后，即便对手能重写审计文件也无法伪造出校验通过的链。"""
    path = tmp_path / "keyed.jsonl"
    log = AuditLog(path, hmac_key="super-secret-key")
    assert log.keyed is True
    log.append("action", session="s", payload={"verdict": "allow"})
    log.append("action", session="s", payload={"verdict": "block"})

    assert AuditLog(path, hmac_key="super-secret-key").verify() == (True, None)
    assert AuditLog(path, hmac_key="wrong-key").verify() == (False, 1)
    assert AuditLog(path).verify() == (False, 1)

    # 对手用无密钥链整条重写审计文件，在持有密钥的校验方下依然失败
    forged = AuditLog(tmp_path / "forged.jsonl")
    forged.append("action", session="s", payload={"verdict": "allow"})
    path.write_text((tmp_path / "forged.jsonl").read_text(encoding="utf-8"), encoding="utf-8")
    assert AuditLog(path, hmac_key="super-secret-key").verify() == (False, 1)


def test_concurrent_subprocess_appends_keep_chain_intact(tmp_path: Path) -> None:
    """多进程并发追加审计：fcntl.flock 保护下 seq 连续且 sha256 链不损坏。"""
    import os
    import subprocess
    import sys

    state = tmp_path / "state"
    env = {**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])}
    procs = [
        subprocess.Popen(
            [
                sys.executable, "-m", "antiai", "check",
                "--state-dir", str(state), "--session", "mp-ok",
                "--tool", "file.read", "--path", "/tmp/a.md",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        for _ in range(4)
    ]
    codes = [p.wait(timeout=30) for p in procs]
    assert codes == [0, 0, 0, 0]
    log = AuditLog(state / "audit" / "mp-ok.jsonl")
    records = log.read()
    assert len(records) == 4
    assert [r["seq"] for r in records] == [1, 2, 3, 4]
    assert log.verify() == (True, None)
