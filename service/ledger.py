"""处置台本地台账的读写。

台账是处置方自己的记录：导入的来源事实快照、认领与核准、设备命令
及其回执、放行资格与交割。写盘用临时文件替换，避免半截文件。
"""
from __future__ import annotations

import json
from pathlib import Path


def empty():
    return {
        "clock": 0,
        "seq": 0,
        "facts": {},
        "media": {},
        "items": {},
        "commands": {},
        "custody": {},
        "journal": [],
    }


def load(path):
    path = Path(path)
    ledger = empty()
    if path.exists():
        ledger.update(json.loads(path.read_text(encoding="utf-8")))
    return ledger


def save(ledger, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(json.dumps(ledger, ensure_ascii=False, indent=2), encoding="utf-8")
    temp.replace(path)
